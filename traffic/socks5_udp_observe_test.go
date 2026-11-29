package traffic

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
)

// The seen-set stays bounded and never silences a destination it has no
// room for.
func TestUDPObserveSetBoundedNeverSilent(t *testing.T) {
	s := udpObserveSet{}
	for i := range maxObservedUDPDests + 50 {
		if !s.shouldObserve(fmt.Sprintf("10.0.0.1:%d", i)) {
			t.Fatalf("new destination %d not observed", i)
		}
	}
	if len(s) != maxObservedUDPDests {
		t.Fatalf("seen-set size %d, want %d", len(s), maxObservedUDPDests)
	}
	if s.shouldObserve("10.0.0.1:0") {
		t.Fatal("a remembered destination was observed again")
	}
	if !s.shouldObserve(fmt.Sprintf("10.0.0.1:%d", maxObservedUDPDests+10)) {
		t.Fatal("a destination past the cap was silenced on a repeat")
	}
	if len(s) != maxObservedUDPDests {
		t.Fatalf("seen-set grew past the cap: %d", len(s))
	}
}

// An association talking to more destinations than the seen-set holds:
// every forwarded datagram's destination is observed (the first 256 once,
// the rest at every datagram), and the datagram cap still closes it.
func TestSOCKS5UDPObservesPastSeenSetCap(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	echo, _ := startUDPEchoServer(t, "127.0.0.1:0")
	echoAddr := echo.LocalAddr().(*net.UDPAddr)

	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	fa := &fakeAttributor{attr: taskAttr(8)}
	tr.SetAttributor(fa)

	const (
		dests     = maxObservedUDPDests + 44 // 300
		extra     = dests - maxObservedUDPDests
		forwarded = dests + extra // c2s datagrams sent below
		maxDgrams = 2*forwarded + 2
	)
	proxyAddr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0", EnableUDP: true,
		UDPMaxDatagrams: maxDgrams,
		// Every logical destination is relayed to the one echo server.
		ResolveUDP4: func(ctx context.Context, addr string) (*net.UDPAddr, error) { return echoAddr, nil }})
	if err != nil {
		t.Fatal(err)
	}
	ctrl, relay, rep := socks5UDPAssociate(t, proxyAddr, true, socks5AtypIPv4, "0.0.0.0", 0)
	if rep != socks5RepSuccess {
		t.Fatalf("rep 0x%02x", rep)
	}
	defer ctrl.Close()
	cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	dest := func(i int) (net.IP, int) { return net.IPv4(10, 77, byte(i/250), byte(i%250+1)), 9 }
	roundTrip := func(i int) {
		t.Helper()
		ip, port := dest(i)
		if _, err := cli.WriteToUDP(makeClientUDPPacketIPv4(ip, port, 0, []byte("q")), relay); err != nil {
			t.Fatal(err)
		}
		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		if _, _, err := cli.ReadFromUDP(buf); err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}
	}
	for i := range dests {
		roundTrip(i)
	}
	// Repeat the destinations the seen-set had no room for: each is observed again.
	for i := maxObservedUDPDests; i < dests; i++ {
		roundTrip(i)
	}

	_, evs := fa.snapshot()
	counts := map[string]int{}
	for _, e := range evs {
		if e.Kind == ConnSOCKSUDP {
			counts[e.Dest]++
		}
	}
	total := 0
	for i := range dests {
		ip, port := dest(i)
		d := net.JoinHostPort(ip.String(), fmt.Sprint(port))
		want := 1
		if i >= maxObservedUDPDests {
			want = 2
		}
		if counts[d] != want {
			t.Fatalf("destination %d (%s) observed %d times, want %d", i, d, counts[d], want)
		}
		total += counts[d]
	}
	if total != forwarded || len(counts) != dests {
		t.Fatalf("observed %d datagrams over %d destinations, want %d over %d", total, len(counts), forwarded, dests)
	}
	if got := waitScopes(t, tr, "raw_udp_datagrams", 2*forwarded); len(got) != 2*forwarded {
		t.Fatalf("recorded %d datagrams, want %d", len(got), 2*forwarded)
	}

	// The datagram cap still holds: one more round trip fills it (2 left),
	// the next datagram closes the association.
	roundTrip(0)
	ip, port := dest(1)
	if _, err := cli.WriteToUDP(makeClientUDPPacketIPv4(ip, port, 0, []byte("q")), relay); err != nil {
		t.Fatal(err)
	}
	_ = ctrl.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := ctrl.Read(make([]byte, 1)); err == nil {
		t.Fatal("control connection still open past the datagram cap")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("association not closed at the datagram cap")
	}
	if got := waitScopes(t, tr, "raw_udp_datagrams", maxDgrams); len(got) != maxDgrams {
		t.Fatalf("recorded %d datagrams, want the cap %d", len(got), maxDgrams)
	}
}
