package traffic

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
)

// RelayGuard binds each SOCKS5 UDP relay socket to the uid of its
// association's owner in the egress firewall, so the owner is checked when a
// datagram is SENT (the kernel reads the sending socket's uid), not when the
// relay looks the socket up afterwards. A lookup after the read sees the
// socket table at lookup time: a uid sharing the owner's source port with
// SO_REUSEADDR, sending and closing at once, would otherwise be attributed to
// the owner. The server installs it (SetRelayGuard) whenever its firewall
// table is installed (audit and on): like the datagram owner check, it
// protects the ownership of the association and is not a scope decision.
type RelayGuard interface {
	// RelayPortOpened allows UDP datagrams to relay only from sockets of uid
	// and drops them from every other uid. It is called before the reply to
	// UDP ASSOCIATE; an error refuses the association (fail closed). release
	// removes the binding; it is called once, after the relay socket is
	// closed, and removes only this binding (a later association may get
	// the same port back).
	RelayPortOpened(uid uint32, relay netip.AddrPort) (release func(), err error)
}

// SetRelayGuard installs the relay guard; nil removes it. Associations
// already open keep their binding until they close.
func (t *Traffic) SetRelayGuard(g RelayGuard) {
	if g == nil {
		t.relayGuard.Store(nil)
		return
	}
	t.relayGuard.Store(&g)
}

func (t *Traffic) currentRelayGuard() RelayGuard {
	if t == nil {
		return nil
	}
	if p := t.relayGuard.Load(); p != nil {
		return *p
	}
	return nil
}

// guardRelay binds relay to the association's owner (RelayGuard), before the
// ASSOCIATE reply. The returned release closes relay and then removes the
// binding, so the port is never open to every uid while the socket lives.
// Without a guard it does nothing. With one, an owner that is not known
// (attribution off, or the control connection's owner unknown) or a binding
// that cannot be installed refuses the association.
func (s *socks5Server) guardRelay(relay *net.UDPConn, attr Attribution, looked bool) (release func(), err error) {
	g := s.t.currentRelayGuard()
	if g == nil {
		return func() {}, nil
	}
	refuse := func(err error) (func(), error) {
		slog.Warn("[traffic/socks5-udp] UDP ASSOCIATE refused: the relay port cannot be bound to the association's owner", "err", err)
		return nil, err
	}
	switch {
	case !looked:
		return refuse(errors.New("attribution is off: the association has no owner"))
	case attr.Class == OwnerUnknown:
		return refuse(fmt.Errorf("the owner of the control connection is unknown: %s", attr.Reason))
	}
	la, ok := relay.LocalAddr().(*net.UDPAddr)
	if !ok || la == nil {
		return refuse(errors.New("the relay socket has no UDP address"))
	}
	ap := la.AddrPort()
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	rel, err := g.RelayPortOpened(attr.UID, ap)
	if err != nil {
		return refuse(fmt.Errorf("bind relay %s to uid %d: %w", ap, attr.UID, err))
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = relay.Close()
			if rel != nil {
				rel()
			}
		})
	}, nil
}
