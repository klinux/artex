package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/dnsstub"
	"github.com/Autumn-27/artex/egressfw"
)

// The DNS stub of the task uids (design 5.6, P3b). With per-task isolation
// in audit or on, StartTaskFirewall starts it before the table and renders
// the redirect mode: every port-53 packet of a policed uid (UDP and TCP, any
// resolver, Docker's 127.0.0.11 included) is translated to it.
//
// ARTEX_TASK_DNS selects the mode: "stub" (default) or "resolvers" (today's
// behaviour: the resolvers of /etc/resolv.conf accepted on port 53, no
// redirect; a tool with its own resolver list then gets no DNS).
//
// Fail closed (5.10). The stub cannot start (its port is busy):
//   - on: the redirect is rendered anyway, so DNS fails (no packet reaches a
//     resolver), every agent process start is refused (DNSReady), and the
//     start is retried every taskDNSRetry; it then serves IPv4 only (IPv6
//     port 53 stays refused, the ruleset was rendered without it);
//   - audit: logged, and the resolvers mode is used (audit confines nothing,
//     so it must not break DNS either).
//
// A listener that stops serving later is reported by DNSReady (on: process
// starts refused; DNS of the running ones fails). The stub keeps its sockets
// for the life of the server: a task uid cannot bind the port while it runs.

const envTaskDNS = "ARTEX_TASK_DNS"

// Variables for the tests.
var (
	taskDNSListen4 = netip.MustParseAddrPort("127.0.0.1:5353")
	taskDNSListen6 = netip.MustParseAddrPort("[::1]:5353")
	taskDNSRetry   = 10 * time.Second
)

// taskDNS holds the running stub.
type taskDNS struct {
	mu   sync.Mutex
	stub *dnsstub.Stub
	err  error // why it does not run
}

func (d *taskDNS) ready() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stub == nil {
		if d.err != nil {
			return d.err
		}
		return errors.New("not started")
	}
	return d.stub.Healthy()
}

func (d *taskDNS) set(s *dnsstub.Stub, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stub, d.err = s, err
}

// startTaskDNS starts the stub and sets the DNS fields of o.
func startTaskDNS(ctx context.Context, o *firewallOptions) {
	switch v := strings.TrimSpace(os.Getenv(envTaskDNS)); v {
	case "", "stub":
	case "resolvers":
		log.Printf("[isolation/dns] %s=resolvers: port 53 to %v accepted, no stub (tools with their own resolvers get no DNS)", envTaskDNS, o.Resolvers)
		return
	default:
		log.Printf("[isolation/dns] %s=%q is not stub or resolvers: using the stub", envTaskDNS, v)
	}
	d := &taskDNS{}
	cfg := taskDNSConfig(o.Resolvers, taskDNSListen6)
	s, err := dnsstub.Start(cfg)
	if err == nil {
		d.set(s, nil)
		o.DNSStub, o.DNSStub6, o.DNSReady = s.Addr4(), s.Addr6(), d.ready
		on := s.Addr4().String()
		if s.Addr6().IsValid() {
			on += " and " + s.Addr6().String()
		} else {
			on += " (no IPv6: IPv6 port 53 is refused)"
		}
		log.Printf("[isolation/dns] stub on %s, forwarding to %v: every port-53 packet of the task uids goes to it", on, o.Resolvers)
		go func() { <-ctx.Done(); _ = s.Close() }()
		return
	}
	err = fmt.Errorf("%w%s", err, portHolder(taskDNSListen4))
	if !o.Enforce {
		log.Printf("[isolation/dns] audit: %v; the resolvers mode is used instead (nothing is confined in audit)", err)
		return
	}
	log.Printf("[isolation/dns] ALERT: %v; DNS of the task uids fails and no agent process may start until the stub runs (retried every %s)", err, taskDNSRetry)
	d.set(nil, err)
	o.DNSStub, o.DNSReady = taskDNSListen4, d.ready
	go d.retry(ctx, taskDNSConfig(o.Resolvers, netip.AddrPort{}))
}

// retry starts the stub (IPv4 only) until it runs.
func (d *taskDNS) retry(ctx context.Context, cfg dnsstub.Config) {
	t := time.NewTicker(taskDNSRetry)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s, err := dnsstub.Start(cfg)
		if err != nil {
			d.set(nil, fmt.Errorf("%w%s", err, portHolder(cfg.Listen4)))
			continue
		}
		d.set(s, nil)
		log.Printf("[isolation/dns] stub on %s (IPv4 only until the next start): agent processes may start", s.Addr4())
		<-ctx.Done()
		_ = s.Close()
		return
	}
}

func taskDNSConfig(resolvers []netip.AddrPort, listen6 netip.AddrPort) dnsstub.Config {
	return dnsstub.Config{
		Listen4:   taskDNSListen4,
		Listen6:   listen6,
		Upstreams: resolvers,
		Owner:     egressfw.SourceOwner,
		Logf:      log.Printf,
	}
}

// portHolder names the uid holding the stub's UDP port, if any: a task
// process that bound it before the stub would receive the other tasks'
// queries, which is why the stub refuses to share it.
func portHolder(ap netip.AddrPort) string {
	uid, err := egressfw.SourceOwner("udp", ap)
	if err != nil {
		return ""
	}
	return fmt.Sprintf(" (udp %s is held by uid %d)", ap, uid)
}
