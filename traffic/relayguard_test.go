package traffic

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type relayCall struct {
	uid   uint32
	relay netip.AddrPort
}

// fakeRelayGuard records the bindings; err refuses them.
type fakeRelayGuard struct {
	mu       sync.Mutex
	err      error
	opened   []relayCall
	released []relayCall
	// freeAtRelease: at each release, whether the relay port could be bound
	// again (true: the relay socket was already closed).
	freeAtRelease []bool
}

func (g *fakeRelayGuard) RelayPortOpened(uid uint32, relay netip.AddrPort) (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.err != nil {
		return nil, g.err
	}
	c := relayCall{uid, relay}
	g.opened = append(g.opened, c)
	return func() {
		free := false
		if l, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(relay)); err == nil {
			free = true
			l.Close()
		}
		g.mu.Lock()
		g.released = append(g.released, c)
		g.freeAtRelease = append(g.freeAtRelease, free)
		g.mu.Unlock()
	}, nil
}

func (g *fakeRelayGuard) snapshot() (opened, released []relayCall, free []bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]relayCall(nil), g.opened...), append([]relayCall(nil), g.released...), append([]bool(nil), g.freeAtRelease...)
}

func relayGuardTraffic(t *testing.T, attr *Attribution, g RelayGuard) (*Traffic, string) {
	t.Helper()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	if attr != nil {
		tr.SetAttributor(&fakeAttributor{attr: *attr})
	}
	tr.SetRelayGuard(g)
	addr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0", EnableUDP: true})
	if err != nil {
		t.Fatal(err)
	}
	return tr, addr
}

// The relay port is bound to the owner's uid before the reply, and the
// binding is released once, after the relay socket is closed.
func TestRelayGuardBindsBeforeReplyAndReleasesAfterClose(t *testing.T) {
	g := &fakeRelayGuard{}
	attr := taskAttr(7)
	_, proxy := relayGuardTraffic(t, &attr, g)
	ctrl, relay, rep := socks5UDPAssociate(t, proxy, false, socks5AtypIPv4, "0.0.0.0", 0)
	if rep != socks5RepSuccess {
		t.Fatalf("rep 0x%02x", rep)
	}
	// The reply was read: the binding exists already, for the replied port.
	opened, released, _ := g.snapshot()
	want := relayCall{20001, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(relay.Port))}
	if len(opened) != 1 || opened[0] != want || len(released) != 0 {
		t.Fatalf("opened %v released %v, want one binding %v before the reply", opened, released, want)
	}
	ctrl.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, released, free := g.snapshot()
		if len(released) == 1 {
			if released[0] != want || !free[0] {
				t.Fatalf("released %v (relay socket closed first: %v)", released, free)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the binding was not released when the association closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if _, released, _ := g.snapshot(); len(released) != 1 {
		t.Fatalf("released %d times", len(released))
	}
}

// A binding that cannot be installed refuses the association: no relay
// port is handed out.
func TestRelayGuardFailureRefusesAssociation(t *testing.T) {
	g := &fakeRelayGuard{err: errors.New("nft: table missing")}
	attr := taskAttr(7)
	_, proxy := relayGuardTraffic(t, &attr, g)
	ctrl, relay, rep := socks5UDPAssociate(t, proxy, false, socks5AtypIPv4, "0.0.0.0", 0)
	defer ctrl.Close()
	if rep != socks5RepGeneralFailure || relay.Port != 0 {
		t.Fatalf("rep 0x%02x relay %v, want a general failure and no relay", rep, relay)
	}
}

// With a guard installed, an association whose owner is not known cannot be
// bound and is refused; without one nothing changes.
func TestRelayGuardUnknownOwnerRefused(t *testing.T) {
	unknown := Attribution{Class: OwnerUnknown, Reason: "lookup failed"}
	for name, a := range map[string]*Attribution{"unknown owner": &unknown, "attribution off": nil} {
		g := &fakeRelayGuard{}
		_, proxy := relayGuardTraffic(t, a, g)
		ctrl, _, rep := socks5UDPAssociate(t, proxy, false, socks5AtypIPv4, "0.0.0.0", 0)
		ctrl.Close()
		if opened, _, _ := g.snapshot(); rep != socks5RepGeneralFailure || len(opened) != 0 {
			t.Errorf("%s: rep 0x%02x, %d binding(s); want refused", name, rep, len(opened))
		}
	}
	tr, proxy := relayGuardTraffic(t, nil, nil)
	if tr.currentRelayGuard() != nil {
		t.Fatal("a nil guard is installed")
	}
	ctrl, _, rep := socks5UDPAssociate(t, proxy, false, socks5AtypIPv4, "0.0.0.0", 0)
	ctrl.Close()
	if rep != socks5RepSuccess {
		t.Fatalf("no guard: rep 0x%02x", rep)
	}
}
