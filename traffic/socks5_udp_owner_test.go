package traffic

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
)

// SOCKS5 UDP: each datagram's destination is decided, and each datagram's
// source socket must belong to the association's owner, also after the
// source was pinned (a uid switch on the same address and port).
func TestGateSOCKS5UDPOwnerEveryDatagram(t *testing.T) {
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
	var owner atomic.Uint32
	owner.Store(20001)
	fa := &fakeAttributor{attr: taskAttr(8), udpOwner: func(netip.AddrPort, netip.AddrPort) (uint32, error) { return owner.Load(), nil }}
	tr.SetAttributor(fa)
	g := newFakeGate()
	g.permit("app.test:53", echoAddr.String())
	tr.SetGate(g)
	proxyAddr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0", EnableUDP: true,
		ResolveUDP4: func(context.Context, string) (*net.UDPAddr, error) {
			t.Error("listener resolver used")
			return nil, io.EOF
		}})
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
	send := func(host string) bool {
		pkt := append([]byte{0, 0, 0, socks5AtypDomain, byte(len(host))}, host...)
		pkt = append(pkt, 0, 53)
		pkt = append(pkt, 'q')
		if _, err := cli.WriteToUDP(pkt, relay); err != nil {
			t.Fatal(err)
		}
		_ = cli.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 512)
		_, _, err := cli.ReadFromUDP(buf)
		return err == nil
	}
	if !send("app.test") {
		t.Fatal("approved datagram not relayed")
	}
	if send("evil.test") {
		t.Fatal("unapproved destination relayed")
	}
	owner.Store(20002) // another uid now owns the pinned source
	if send("app.test") {
		t.Fatal("a datagram of another uid joined the association")
	}
	owner.Store(20001)
	if !send("app.test") {
		t.Fatal("the owner's datagram after a refused one was not relayed")
	}
	_, evs := fa.snapshot()
	found := false
	for _, e := range evs {
		if e.Kind == ConnSOCKSUDP && e.Attr.Class == OwnerUnattributed && e.Attr.UID == 20002 {
			found = true
		}
	}
	if !found {
		t.Fatalf("the refused datagram was not reported: %+v", evs)
	}
}
