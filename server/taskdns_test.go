package server

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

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

func withTaskDNSListen(t *testing.T, ap netip.AddrPort) {
	t.Helper()
	old4, old6, oldRetry := taskDNSListen4, taskDNSListen6, taskDNSRetry
	taskDNSListen4, taskDNSListen6, taskDNSRetry = ap, netip.AddrPort{}, 20*time.Millisecond
	t.Cleanup(func() { taskDNSListen4, taskDNSListen6, taskDNSRetry = old4, old6, oldRetry })
}

func TestTaskDNSStubRedirects(t *testing.T) {
	ap := freeLoopbackPort(t)
	withTaskDNSListen(t, ap)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o := firewallOptions{Enforce: true, Policed: []egressfw.UIDRange{{First: 20000, Last: 29999}},
		Resolvers: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53")}}
	startTaskDNS(ctx, &o)
	if o.DNSStub != ap || o.DNSReady == nil || o.DNSReady() != nil {
		t.Fatalf("stub %s, ready set %v", o.DNSStub, o.DNSReady != nil)
	}
	fw := newTaskFirewall(o)
	if fw.cfg.DNS.Mode != egressfw.DNSRedirect || fw.cfg.DNS.Stub4 != ap || fw.cfg.DNS.Stub6.IsValid() {
		t.Fatalf("dns config %+v", fw.cfg.DNS)
	}
	rs, err := egressfw.Render(fw.cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"dnat ip to " + ap.String(), "th dport 53 counter reject"} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset lacks %q", want)
		}
	}
	// The stub's port is held: nobody else binds it.
	if pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap)); err == nil {
		pc.Close()
		t.Fatal("the stub's port could be bound")
	}
}

func TestTaskDNSResolversMode(t *testing.T) {
	withTaskDNSListen(t, freeLoopbackPort(t))
	t.Setenv(envTaskDNS, "resolvers")
	o := firewallOptions{Enforce: true, Resolvers: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53")}}
	startTaskDNS(context.Background(), &o)
	if o.DNSStub.IsValid() || o.DNSReady != nil {
		t.Fatalf("resolvers mode: stub %s", o.DNSStub)
	}
	if fw := newTaskFirewall(o); fw.cfg.DNS.Mode != egressfw.DNSResolvers {
		t.Fatalf("mode %v", fw.cfg.DNS.Mode)
	}
}

// TestTaskDNSBusyPort: the stub's port held by someone else. In audit the
// resolvers mode is used; in on the redirect stays (DNS fails closed),
// process starts are refused, and the stub starts once the port is free.
func TestTaskDNSBusyPort(t *testing.T) {
	ap := freeLoopbackPort(t)
	withTaskDNSListen(t, ap)
	squat, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap))
	if err != nil {
		t.Fatal(err)
	}
	defer squat.Close()

	audit := firewallOptions{Resolvers: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53")}}
	startTaskDNS(context.Background(), &audit)
	if audit.DNSStub.IsValid() || audit.DNSReady != nil {
		t.Fatalf("audit with a busy port: stub %s", audit.DNSStub)
	}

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
	deadline := time.Now().Add(5 * time.Second)
	for o.DNSReady() != nil {
		if time.Now().After(deadline) {
			t.Fatalf("the stub did not start once the port was free: %v", o.DNSReady())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := fw.spawnAllowed(20001); err != nil {
		t.Fatal(err)
	}
}
