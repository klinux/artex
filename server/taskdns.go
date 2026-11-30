package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/dnsstub"
	"github.com/Autumn-27/artex/egressfw"
)

// The DNS stub of the task uids (design 5.6, P3b). With per-task isolation
// on, StartTaskFirewall starts it before the table and renders the redirect
// mode: every port-53 packet of a policed uid (UDP and TCP, any resolver,
// Docker's 127.0.0.11 included) is translated to it, after the kernel's
// per-uid rate limit.
//
// audit always renders the resolvers mode (owner decision, review of #33):
// audit confines nothing, so it must not change the effective resolver,
// refuse queries or rate-limit them. The stub is not started.
//
// ARTEX_TASK_DNS selects the mode in on: "stub" (default) or "resolvers"
// (the P3a behaviour: the resolvers of /etc/resolv.conf accepted on port 53,
// no redirect; a tool with its own resolver list then gets no DNS).
// ARTEX_TASK_DNS_PORT is the stub's loopback port (default 15353, on
// 127.0.0.1 and ::1); it need not be privileged: the port is held, see
// below.
//
// The port is never free while the server lives. The server binds the
// stub's UDP and TCP sockets once (the guardian, independent of the serving
// loop) and serves duplicates of them through a dnsstub.Stub. When the Stub
// stops (a listener dies), the guardian keeps the port bound, so no task
// process can take it and receive the other tasks' queries, and the
// supervisor starts a new Stub on new duplicates (every taskDNSCheck).
// Meanwhile DNSReady reports the failure: in on no agent process starts,
// and DNS of the running ones queues or fails (nothing reaches a resolver).
//
// The guardian cannot be bound at start (the port is busy; the log names
// the uid holding it): the redirect is rendered anyway, so DNS fails, every
// agent process start is refused, and binding is retried; once bound the
// stub serves IPv4 only (the ruleset was rendered without the IPv6 stub, so
// IPv6 port 53 stays refused).

const (
	envTaskDNS      = "ARTEX_TASK_DNS"
	envTaskDNSPort  = "ARTEX_TASK_DNS_PORT"
	defaultDNSPort  = 15353
	taskDNSCheckDef = time.Second
)

// Variables for the tests.
var (
	taskDNSLoopback4 = netip.MustParseAddr("127.0.0.1")
	taskDNSLoopback6 = netip.MustParseAddr("::1")
	taskDNSCheck     = taskDNSCheckDef
	taskDNSLogf      = log.Printf
)

// taskDNSPort reads ARTEX_TASK_DNS_PORT.
func taskDNSPort() uint16 {
	v := strings.TrimSpace(os.Getenv(envTaskDNSPort))
	if v == "" {
		return defaultDNSPort
	}
	n, err := strconv.ParseUint(v, 10, 16)
	if err != nil || n == 0 {
		log.Printf("[isolation/dns] %s=%q is not a port: using %d", envTaskDNSPort, v, defaultDNSPort)
		return defaultDNSPort
	}
	return uint16(n)
}

// taskDNS supervises the stub: the guardian sockets and the current Stub.
type taskDNS struct {
	resolvers []netip.AddrPort
	listen4   netip.AddrPort
	every     time.Duration                    // supervisor period (taskDNSCheck at start)
	logf      func(format string, args ...any) // taskDNSLogf at start

	mu     sync.Mutex
	guard4 *dnsstub.Sockets
	guard6 *dnsstub.Sockets
	stub   *dnsstub.Stub
	err    error // why it does not serve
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

// current returns the serving Stub (tests).
func (d *taskDNS) current() *dnsstub.Stub {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stub
}

// startTaskDNS starts the stub and sets the DNS fields of o. It returns
// the supervisor, nil when no stub runs (audit, resolvers mode).
func startTaskDNS(ctx context.Context, o *firewallOptions) *taskDNS {
	if !o.Enforce {
		log.Printf("[isolation/dns] audit: DNS stays on the resolvers %v (no redirect, no stub): audit changes no traffic", o.Resolvers)
		return nil
	}
	switch v := strings.TrimSpace(os.Getenv(envTaskDNS)); v {
	case "", "stub":
	case "resolvers":
		log.Printf("[isolation/dns] %s=resolvers: port 53 to %v accepted, no stub (tools with their own resolvers get no DNS)", envTaskDNS, o.Resolvers)
		return nil
	default:
		log.Printf("[isolation/dns] %s=%q is not stub or resolvers: using the stub", envTaskDNS, v)
	}
	port := taskDNSPort()
	d := &taskDNS{resolvers: o.Resolvers, listen4: netip.AddrPortFrom(taskDNSLoopback4, port),
		every: taskDNSCheck, logf: taskDNSLogf}
	g4, err := dnsstub.Bind(d.listen4)
	if err != nil {
		err = fmt.Errorf("%w%s", err, portHolder(d.listen4))
		log.Printf("[isolation/dns] ALERT: %v; DNS of the task uids fails and no agent process may start until the stub runs (retried every %s)", err, taskDNSCheck)
		d.err = err
		o.DNSStub, o.DNSReady = d.listen4, d.ready
		go d.supervise(ctx)
		return d
	}
	d.guard4 = g4
	if g6, err := dnsstub.Bind(netip.AddrPortFrom(taskDNSLoopback6, port)); err == nil {
		d.guard6 = g6
	} else {
		log.Printf("[isolation/dns] %v: IPv6 port 53 is refused to the tasks", err)
	}
	d.check()
	o.DNSStub, o.DNSReady = g4.Addr, d.ready
	if d.guard6 != nil {
		o.DNSStub6 = d.guard6.Addr
	}
	on := o.DNSStub.String()
	if o.DNSStub6.IsValid() {
		on += " and " + o.DNSStub6.String()
	}
	log.Printf("[isolation/dns] stub on %s, forwarding to %v: every port-53 packet of the task uids goes to it", on, o.Resolvers)
	go d.supervise(ctx)
	return d
}

// supervise restarts the stub (and binds the guardian) until ctx ends.
func (d *taskDNS) supervise(ctx context.Context) {
	t := time.NewTicker(d.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			d.mu.Lock()
			_ = d.stub.Close()
			_ = d.guard4.Close()
			_ = d.guard6.Close()
			d.mu.Unlock()
			return
		case <-t.C:
			d.check()
		}
	}
}

// check is one supervisor pass: bind the guardian if it is missing, and
// start a Stub on duplicates of it if none serves.
func (d *taskDNS) check() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.guard4 == nil {
		g, err := dnsstub.Bind(d.listen4)
		if err != nil {
			d.err = fmt.Errorf("%w%s", err, portHolder(d.listen4))
			return
		}
		d.guard4 = g // IPv4 only: the ruleset was rendered without IPv6
	}
	if d.stub != nil {
		err := d.stub.Healthy()
		if err == nil {
			return
		}
		d.logf("[isolation/dns] ALERT: the stub stopped (%v): restarting it on the held port", err)
		_ = d.stub.Close()
		d.stub = nil
	}
	s, err := d.startLocked()
	if err != nil {
		d.err = err
		d.logf("[isolation/dns] restart the stub: %v", err)
		return
	}
	d.stub, d.err = s, nil
}

func (d *taskDNS) startLocked() (*dnsstub.Stub, error) {
	k4, err := d.guard4.Dup()
	if err != nil {
		return nil, err
	}
	var k6 *dnsstub.Sockets
	if d.guard6 != nil {
		if k6, err = d.guard6.Dup(); err != nil {
			_ = k4.Close()
			return nil, err
		}
	}
	s, err := dnsstub.Start(dnsstub.Config{
		Sockets4:  k4,
		Sockets6:  k6,
		Upstreams: d.resolvers,
		Owner:     egressfw.SourceOwner,
		Logf:      d.logf,
	})
	if err != nil {
		_ = k4.Close()
		_ = k6.Close()
	}
	return s, err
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
