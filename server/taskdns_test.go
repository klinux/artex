package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Autumn-27/artex/egressfw"
)

// freeLoopbackPort returns a loopback address whose UDP and TCP port are
// both free right now.
func freeLoopbackPort(t *testing.T) netip.AddrPort {
	t.Helper()
	for i := 0; i < 20; i++ {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		ap := pc.LocalAddr().(*net.UDPAddr).AddrPort()
		ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(ap))
		pc.Close()
		if err == nil {
			ln.Close()
			return ap
		}
	}
	t.Fatal("no free port")
	return netip.AddrPort{}
}

// withTaskDNSPort points the stub at a free port, polled fast.
func withTaskDNSPort(t *testing.T) netip.AddrPort {
	t.Helper()
	ap := freeLoopbackPort(t)
	t.Setenv(envTaskDNSPort, strconv.Itoa(int(ap.Port())))
	old := taskDNSCheck
	taskDNSCheck = 20 * time.Millisecond
	t.Cleanup(func() { taskDNSCheck = old })
	return ap
}

func onOptions() firewallOptions {
	return firewallOptions{Enforce: true, Policed: []egressfw.UIDRange{{First: 20000, Last: 29999}},
		Resolvers: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53")}}
}

func portBindable(ap netip.AddrPort) (udp, tcp bool) {
	if pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap)); err == nil {
		pc.Close()
		udp = true
	}
	if ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(ap)); err == nil {
		ln.Close()
		tcp = true
	}
	return udp, tcp
}

func waitReady(t *testing.T, ready func() error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for ready() != nil {
		if time.Now().After(deadline) {
			t.Fatalf("the stub did not come back: %v", ready())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTaskDNSPortEnv(t *testing.T) {
	for v, want := range map[string]uint16{"": 15353, "5300": 5300, "0": 15353, "70000": 15353, "x": 15353} {
		t.Setenv(envTaskDNSPort, v)
		if got := taskDNSPort(); got != want {
			t.Errorf("%q: %d, want %d", v, got, want)
		}
	}
}

// TestTaskDNSAuditKeepsResolvers: audit changes no traffic: no stub, no
// redirect, no rate limit; the resolvers mode is rendered.
func TestTaskDNSAuditKeepsResolvers(t *testing.T) {
	ap := withTaskDNSPort(t)
	o := onOptions()
	o.Enforce = false
	if d := startTaskDNS(context.Background(), &o); d != nil {
		t.Fatal("audit started a stub")
	}
	if o.DNSStub.IsValid() || o.DNSReady != nil {
		t.Fatalf("audit: stub %s", o.DNSStub)
	}
	fw := newTaskFirewall(o)
	if fw.cfg.DNS.Mode != egressfw.DNSResolvers {
		t.Fatalf("audit renders %v", fw.cfg.DNS.Mode)
	}
	rs, err := egressfw.Render(fw.cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, no := range []string{"dns_redirect", "dnat", "dns_rate"} {
		if strings.Contains(rs, no) {
			t.Errorf("audit ruleset has %q", no)
		}
	}
	if !strings.Contains(rs, "127.0.0.11 . 53") {
		t.Errorf("audit ruleset lacks the resolver")
	}
	if u, tc := portBindable(ap); !u || !tc {
		t.Fatal("audit bound the stub's port")
	}
}

func TestTaskDNSStubRedirects(t *testing.T) {
	ap := withTaskDNSPort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := onOptions()
	d := startTaskDNS(ctx, &o)
	if d == nil || o.DNSStub != ap || o.DNSReady == nil || o.DNSReady() != nil {
		t.Fatalf("stub %s, ready set %v", o.DNSStub, o.DNSReady != nil)
	}
	fw := newTaskFirewall(o)
	if fw.cfg.DNS.Mode != egressfw.DNSRedirect || fw.cfg.DNS.Stub4 != ap {
		t.Fatalf("dns config %+v", fw.cfg.DNS)
	}
	rs, err := egressfw.Render(fw.cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"dnat ip to " + ap.String(), "update @dns_rate { meta skuid limit rate over 500/second burst 1000 packets }"} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset lacks %q", want)
		}
	}
	if u, tc := portBindable(ap); u || tc {
		t.Fatalf("the stub's port could be bound (udp %v, tcp %v)", u, tc)
	}
}

func TestTaskDNSResolversMode(t *testing.T) {
	withTaskDNSPort(t)
	t.Setenv(envTaskDNS, "resolvers")
	o := onOptions()
	if d := startTaskDNS(context.Background(), &o); d != nil || o.DNSStub.IsValid() || o.DNSReady != nil {
		t.Fatalf("resolvers mode: stub %s", o.DNSStub)
	}
	if fw := newTaskFirewall(o); fw.cfg.DNS.Mode != egressfw.DNSResolvers {
		t.Fatalf("mode %v", fw.cfg.DNS.Mode)
	}
}

// TestTaskDNSRestart: the serving Stub stops; the guardian keeps the port
// bound (UDP and TCP), DNSReady reports it, and the supervisor serves the
// port again with a new Stub.
func TestTaskDNSRestart(t *testing.T) {
	ap := withTaskDNSPort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := onOptions()
	o.Resolvers = nil // SERVFAIL: an answer is enough
	d := startTaskDNS(ctx, &o)
	first := d.current()
	first.Close()
	if u, tc := portBindable(ap); u || tc {
		t.Fatalf("port free after the stub stopped (udp %v, tcp %v)", u, tc)
	}
	waitReady(t, o.DNSReady)
	if d.current() == first {
		t.Fatal("not restarted")
	}
	for _, network := range []string{"udp", "tcp"} {
		m := new(dns.Msg)
		m.SetQuestion("a.example.", dns.TypeA)
		if _, _, err := (&dns.Client{Net: network, Timeout: 2 * time.Second}).Exchange(m, ap.String()); err != nil {
			t.Fatalf("restarted stub over %s: %v", network, err)
		}
	}
	cancel()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if u, tc := portBindable(ap); u && tc {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the port is still held after the server stopped")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestTaskDNSBusyPort: the stub's port held by someone else at start: the
// redirect stays (DNS fails closed), the holder is named, process starts
// are refused, and the stub starts once the port is free.
func TestTaskDNSBusyPort(t *testing.T) {
	ap := withTaskDNSPort(t)
	squat, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap))
	if err != nil {
		t.Fatal(err)
	}
	defer squat.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fw, _, _, _ := testFirewall(t, true)
	o := fw.o
	startTaskDNS(ctx, &o)
	if o.DNSStub != ap || o.DNSStub6.IsValid() || o.DNSReady == nil {
		t.Fatalf("on with a busy port: stub %s %s", o.DNSStub, o.DNSStub6)
	}
	err = o.DNSReady()
	if err == nil || !strings.Contains(err.Error(), "held by uid") {
		t.Fatalf("ready: %v (the holder must be named)", err)
	}
	fw.o = o
	fw.cfg = fw.baseConfig()
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	if err := fw.spawnAllowed(20001); err == nil || !strings.Contains(err.Error(), "DNS stub") {
		t.Fatalf("spawn allowed without the stub: %v", err)
	}
	squat.Close()
	waitReady(t, o.DNSReady)
	if err := fw.spawnAllowed(20001); err != nil {
		t.Fatal(err)
	}
}

// TestTaskDNSReachable: the stub addresses the server sets (the configured
// port; Stub6 only with an IPv6 stub) are what P3c's start-up sweep keeps
// through Config.Reachable: the stub on TCP and UDP, and port 53 of every
// address only for a family that is redirected.
func TestTaskDNSReachable(t *testing.T) {
	for _, v6 := range []bool{true, false} {
		ap := withTaskDNSPort(t)
		old6 := taskDNSLoopback6
		if !v6 {
			taskDNSLoopback6 = netip.MustParseAddr("2001:db8::1") // not loopback: no IPv6 stub
		}
		ctx, cancel := context.WithCancel(context.Background())
		o := onOptions()
		startTaskDNS(ctx, &o)
		taskDNSLoopback6 = old6
		if o.DNSStub != ap {
			t.Fatalf("stub %s, want the configured port %s", o.DNSStub, ap)
		}
		if !v6 && o.DNSStub6.IsValid() {
			t.Fatalf("no IPv6 stub, yet Stub6 %s", o.DNSStub6)
		}
		cfg := newTaskFirewall(o).cfg
		if cfg.DNS.Stub4 != ap || cfg.DNS.Stub6 != o.DNSStub6 {
			t.Fatalf("ruleset stubs %s %s", cfg.DNS.Stub4, cfg.DNS.Stub6)
		}
		var got []string
		for _, a := range cfg.Reachable() {
			got = append(got, fmt.Sprintf("%s|%d|%d", a.Prefix, a.Proto, a.Port))
		}
		all := strings.Join(got, " ")
		host := netip.PrefixFrom(ap.Addr(), 32).String()
		for _, want := range []string{
			fmt.Sprintf("%s|%d|%d", host, egressfw.ProtoTCP, ap.Port()),
			fmt.Sprintf("%s|%d|%d", host, egressfw.ProtoUDP, ap.Port()),
			"0.0.0.0/0|0|53",
		} {
			if !strings.Contains(all, want) {
				t.Errorf("v6=%v: Reachable lacks %s: %s", v6, want, all)
			}
		}
		if has := strings.Contains(all, "::/0|0|53"); has != o.DNSStub6.IsValid() {
			t.Errorf("v6=%v: IPv6 port 53 kept=%v with Stub6 %s", v6, has, o.DNSStub6)
		}
		if o.DNSStub6.IsValid() && !strings.Contains(all, o.DNSStub6.Addr().String()) {
			t.Errorf("IPv6 stub %s not kept: %s", o.DNSStub6, all)
		}
		cancel()
		time.Sleep(50 * time.Millisecond) // the supervisor releases the port
	}
}
