package traffic

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/Autumn-27/artex/db"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Task attribution of the agent-facing listeners (design 5.7, phase P2a).
//
// On accept, each listener asks the installed Attributor who owns the client
// socket (the kernel's answer, egressfw.SocketOwner) and which task or
// conversation that uid serves. The answer rides with the connection: in the
// MITM proxy per client connection (clientAttr, read by every request of the
// connection), in SOCKS5 and the transparent listener in the dial context
// (WithAttribution). It is recorded on the captured traffic and reported to
// the Attributor's Observe (audit logging).
//
// P2a observes only: no listener refuses or reroutes anything on the
// attribution. Seams for the later phases:
//   - P2b (gating): sink.Requestheaders (CONNECT and each plain-HTTP request,
//     see the TODO there) and the dial contexts of SOCKS5 / transparent, which
//     carry the Attribution for DialSOCKS5 to map to an intercept.TargetScope.
//   - P2c (connection registry, flows.go): the same points; every admission
//     gets its registry entry, keyed by Attribution.Scope, at the decision.
//
// With no Attributor installed (ARTEX_TASK_ISOLATION=off) nothing is looked
// up: the listeners behave exactly as before and nothing is attributed.

// OwnerClass says what the owner of a client socket is.
type OwnerClass string

const (
	// OwnerServer is uid 0: the server's own in-process clients.
	OwnerServer OwnerClass = "server"
	// OwnerTask is a uid with an active identity of a task or conversation.
	OwnerTask OwnerClass = "task"
	// OwnerUntasked is the shared executor uid (10001): MCP discovery, the
	// isolation self-test, the operator's browser profile.
	OwnerUntasked OwnerClass = "untasked"
	// OwnerUnattributed is any other uid: one of the task range without an
	// active identity (draining, quarantined, released, never allocated) or
	// a uid outside it. Never mapped to a scope.
	OwnerUnattributed OwnerClass = "unattributed"
	// OwnerUnknown means the owner could not be established (lookup error,
	// ambiguous answer, the client already gone). Never guessed.
	OwnerUnknown OwnerClass = "unknown"
)

// Attribution is who a client connection belongs to.
type Attribution struct {
	Class OwnerClass
	// UID is the owner of the client socket; meaningless for OwnerUnknown.
	UID uint32
	// Scope is the task or conversation; set only for OwnerTask.
	Scope db.TargetScopeRef
	// Reason explains OwnerUnattributed (the identity's state) and
	// OwnerUnknown (the lookup error).
	Reason string
}

// Attributed reports whether the connection belongs to a task or conversation.
func (a Attribution) Attributed() bool {
	return a.Class == OwnerTask && (a.Scope.TaskID > 0 || a.Scope.ConversationID > 0)
}

// recordScope is the scope captured traffic is recorded under: only an
// attributed connection has one.
func (a Attribution) recordScope() db.TargetScopeRef {
	if !a.Attributed() {
		return db.TargetScopeRef{}
	}
	return a.Scope
}

// Listener kinds reported in ConnEvent.Kind.
const (
	ConnConnect     = "connect"     // a CONNECT of the recording proxy
	ConnHTTP        = "http"        // a plain-HTTP request of the recording proxy
	ConnSOCKSTCP    = "socks-tcp"   // a SOCKS5 CONNECT
	ConnSOCKSUDP    = "socks-udp"   // a destination of a SOCKS5 UDP association
	ConnTransparent = "transparent" // a connection redirected to the transparent listener
)

// ConnEvent is one attributed connection (or new destination of a UDP
// association) a listener reports to Attributor.Observe.
type ConnEvent struct {
	Kind string
	// Dest is the destination as the client named it, host:port.
	Dest string
	Attr Attribution
}

// Attributor resolves client connections to their owner and observes them.
// The server installs it (SetAttributor) when per-task isolation is in audit
// (or, from P2b, on) mode.
type Attributor interface {
	// Attribute names the owner of the client socket of an accepted TCP
	// connection: peer is the connection's remote address (the client
	// socket's own address), dst the address the client connected to (the
	// listener, or for a redirected connection its original destination).
	// It must fail closed: OwnerUnknown when the owner is not certain.
	Attribute(peer, dst netip.AddrPort) Attribution
	// Observe is told of each connection a listener handles. It must not
	// block (the listener calls it inline).
	Observe(ConnEvent)
}

// SetAttributor installs the task attributor; nil turns attribution off.
// Connections already accepted keep the attribution they got.
func (t *Traffic) SetAttributor(a Attributor) {
	if a == nil {
		t.attributor.Store(nil)
		return
	}
	t.attributor.Store(&a)
}

func (t *Traffic) currentAttributor() Attributor {
	if t == nil {
		return nil
	}
	if p := t.attributor.Load(); p != nil {
		return *p
	}
	return nil
}

type attributionCtxKey struct{}

// WithAttribution returns a child context carrying the attribution of the
// client connection a dial is made for.
func WithAttribution(ctx context.Context, a Attribution) context.Context {
	return context.WithValue(ctx, attributionCtxKey{}, a)
}

// AttributionFromContext returns the attribution carried by ctx (ok is false
// when the connection was not looked up: attribution off).
func AttributionFromContext(ctx context.Context) (Attribution, bool) {
	a, ok := ctx.Value(attributionCtxKey{}).(Attribution)
	return a, ok
}

// addrPortOf reads a TCP address; ok is false for anything else.
func addrPortOf(a net.Addr) (netip.AddrPort, bool) {
	if ta, ok := a.(*net.TCPAddr); ok && ta != nil {
		ap := ta.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ap.IsValid()
	}
	return netip.AddrPort{}, false
}

// attributeConn attributes an accepted connection whose client connected to
// dst (zero: the connection's local address). ok is false when attribution
// is off.
func (t *Traffic) attributeConn(c net.Conn, dst netip.AddrPort) (Attribution, bool) {
	a := t.currentAttributor()
	if a == nil {
		return Attribution{}, false
	}
	peer, okPeer := addrPortOf(c.RemoteAddr())
	if !dst.IsValid() {
		dst, _ = addrPortOf(c.LocalAddr())
	}
	if !okPeer || !dst.IsValid() {
		return Attribution{Class: OwnerUnknown, Reason: "the connection has no TCP address pair"}, true
	}
	return a.Attribute(peer, dst), true
}

// observe reports a connection to the attributor, when one is installed.
func (t *Traffic) observe(kind, dest string, attr Attribution, looked bool) {
	if !looked {
		return
	}
	if a := t.currentAttributor(); a != nil {
		a.Observe(ConnEvent{Kind: kind, Dest: dest, Attr: attr})
	}
}

// clientAttr is the attribution of one MITM client connection, looked up
// once, at its first request, and the gate's admissions of the connection
// (gate.go): the CONNECT target, and each plain-HTTP destination.
type clientAttr struct {
	once   sync.Once
	attr   Attribution
	looked bool

	// conn is the client connection, closed when its route is retired.
	conn net.Conn

	mu          sync.Mutex
	connectDest string // normalised host:port of the CONNECT; "" for plain HTTP
	connect     *Admission
	http        map[string]Admission // by normalised host:port
	// route is the egress route of the connection's first admission: every
	// admission and upstream connection of this client connection belongs to
	// it (gate.go). nil until the gate admitted something.
	route *egressRoute
	// flows are the registry handles of the connection's admissions, by
	// normalised destination (flows.go); released when the client
	// connection closes.
	flows map[string]*flowHandle
	// closed: the client connection was forgotten (forgetClient).
	closed bool
}

// clientAttribution returns the attribution of the flow's client connection.
// The lookup runs in the connection's goroutine at its first request (not in
// go-mitmproxy's accept loop, which calls ClientConnected inline), while the
// client is necessarily still connected.
func (t *Traffic) clientAttribution(f *mproxy.Flow) (Attribution, bool) {
	if f == nil || f.ConnContext == nil {
		return Attribution{}, false
	}
	ca := t.clientState(f.ConnContext.ClientConn)
	if ca == nil {
		return Attribution{}, false
	}
	return ca.attr, ca.looked
}

// clientState returns the state of a client connection, looking its owner up
// at the first call; nil when attribution is off (and was off when the
// connection was first seen) or the connection is unusable.
func (t *Traffic) clientState(cc *mproxy.ClientConn) *clientAttr {
	if cc == nil || cc.Conn == nil {
		return nil
	}
	v, ok := t.clientAttrs.Load(cc.Id)
	if !ok {
		if t.currentAttributor() == nil && t.currentGate() == nil {
			return nil
		}
		v, _ = t.clientAttrs.LoadOrStore(cc.Id, &clientAttr{conn: cc.Conn})
	}
	ca := v.(*clientAttr)
	ca.once.Do(func() {
		ca.attr, ca.looked = t.attributeConn(cc.Conn, netip.AddrPort{})
		if !ca.looked && t.currentGate() != nil {
			// A gate without an attributor: nothing can be attributed.
			ca.attr, ca.looked = Attribution{Class: OwnerUnknown, Reason: "no attributor is installed"}, true
		}
	})
	return ca
}

// flowScope is the scope a flow's exchange is recorded under.
func (t *Traffic) flowScope(f *mproxy.Flow) db.TargetScopeRef {
	if f == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return db.TargetScopeRef{}
	}
	v, ok := t.clientAttrs.Load(f.ConnContext.ClientConn.Id)
	if !ok {
		return db.TargetScopeRef{}
	}
	ca := v.(*clientAttr)
	// Requestheaders ran the lookup before any recording of this flow.
	ca.once.Do(func() {})
	return ca.attr.recordScope()
}

// forgetClient drops a closed client connection's attribution.
func (t *Traffic) forgetClient(c *mproxy.ClientConn) {
	if c == nil {
		return
	}
	v, ok := t.clientAttrs.LoadAndDelete(c.Id)
	if !ok {
		return
	}
	ca := v.(*clientAttr)
	ca.mu.Lock()
	hs := ca.flows
	ca.flows, ca.closed = nil, true
	ca.mu.Unlock()
	for _, h := range hs {
		h.release()
	}
}
