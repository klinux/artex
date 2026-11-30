package traffic

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/intercept"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Per-task gating of the agent-facing listeners (design 5.7, phase P2b).
//
// With a Gate installed (SetGate), every connection a listener handles for
// an owner other than the server (uid 0) is decided by the Gate before
// anything goes upstream, and the upstream connection is opened by the
// Admission the Gate returned (the exact addresses the decision approved):
//
//   - recording proxy: each CONNECT and each plain-HTTP request in
//     Requestheaders (a refusal is answered 403 with the platform code in
//     X-Artex-Platform-Code); every upstream dial of go-mitmproxy goes through
//     the dial hook (upstreamDial), which dials the connection's admission
//     for that destination or, for a destination no request admitted (a
//     rewritten host), decides it there. Upstream connections live per client
//     connection (go-mitmproxy's ServerConn, and with the hook its separate
//     client), so a connection admitted for one scope is never reused by
//     another. Inside an intercepted tunnel a request is refused when its
//     Host, absolute URI or TLS SNI names another host than the CONNECT.
//   - SOCKS5 CONNECT, each SOCKS5 UDP datagram, the transparent listener.
//
// Route immutability (recording proxy): a decision is taken for one egress
// route (direct, or through the global egress proxy: a name-only pin is
// admitted only through it) and holds only for that route. A client
// connection is pinned to the route generation of its first admission; each
// admission carries its route; the upstream proxy lookup (upstreamProxy) and
// the dial hook use the admission's route and fail when the current
// generation is another one, and a request of a client connection pinned to
// an older generation is refused, so no upstream connection of that
// connection (its ServerConn or its separate client's pool) is reused under
// the new route. SetUpstreamProxy closes the client connections of the
// previous generation. Failing (instead of deciding again at dial time) keeps
// one decision per request: the client opens a new connection, decided for
// the new route.
//
// Every admission is registered in the connection registry (flows.go, P2c)
// at the decision: a revocation of its scope closes the flow, and an
// admission revoked before its dial is refused at the dial.
//
// The policy (which owner gets what) is the Gate's: the server's refuses
// every owner that is not an attributed task (fail closed) and applies the
// scope's target gate to the others. The server installs a Gate only when
// isolation enforces (ARTEX_TASK_ISOLATION=on, still refused at start-up
// until the connection registry and the firewall exist); in audit mode
// nothing is installed and the listeners only observe (attribution.go).

// Gate decides the connections of attributed owners.
type Gate interface {
	// Admit decides the connection of attr to dest (host:port) on listener
	// kind (Conn* constants). viaUpstream: the recording proxy forwards it
	// through the global egress proxy. A refusal is an error whose text is
	// shown to the client (intercept.IsTargetBlocked gives its code).
	Admit(ctx context.Context, kind string, attr Attribution, dest string, viaUpstream bool) (Admission, error)
}

// Admission is an admitted connection.
type Admission struct {
	// Dest is the destination as decided (normalised host:port).
	Dest string
	// Dial opens the TCP connection to the approved addresses.
	Dial func(ctx context.Context, network string) (net.Conn, error)
	// UDP4 is the approved IPv4 destination of a UDP datagram.
	UDP4 func() (*net.UDPAddr, error)
	// By is what admitted it (the pin, exemption or recon source, the exact
	// addresses), recorded in the connection registry (flows.go) so that a
	// revocation closes precisely the flows it admitted.
	By AdmittedBy

	// route is the egress route the recording proxy asked the gate for.
	route *egressRoute
	// handle is the admission's entry in the connection registry (flows.go),
	// from the decision on; Dial and UDP4 refuse once it is revoked.
	handle *flowHandle
}

// egressRoute is one generation of the recording proxy's egress route.
type egressRoute struct {
	gen   uint64
	proxy *url.URL // nil: targets are dialled directly
}

// directRoute is the route of the zero value: direct, generation 0.
var directRoute = &egressRoute{}

func (t *Traffic) currentRoute() *egressRoute {
	if t == nil {
		return directRoute
	}
	if r := t.route.Load(); r != nil {
		return r
	}
	return directRoute
}

func sameProxyURL(a, b *url.URL) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.String() == b.String()
}

// errRouteChanged refuses a connection whose admission was decided for
// another route generation than the current one.
func errRouteChanged(dest string) error {
	return intercept.NewTargetRefusal(intercept.TargetGateUnavailable, dest,
		"the egress route (the global egress proxy) changed after this connection was admitted; open a new connection")
}

// pinRoute pins ca to rt at its first admission and reports whether ca
// belongs to rt and rt is still the current route. Checked under ca.mu
// after the pin, so a SetUpstreamProxy either sees the pin (and closes the
// connection) or published its route before the check (which then fails).
func (t *Traffic) pinRoute(ca *clientAttr, rt *egressRoute) bool {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.route == nil {
		ca.route = rt
	}
	return ca.route.gen == rt.gen && t.currentRoute().gen == rt.gen
}

// onRoute reports, at an upstream connection, whether ca was pinned to rt
// by an admission and rt is still the current route. A client connection
// never pinned has had no admission: its state was dropped (the connection
// closed), and nothing is dialled for it.
func (t *Traffic) onRoute(ca *clientAttr, rt *egressRoute) bool {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.route != nil && ca.route.gen == rt.gen && t.currentRoute().gen == rt.gen
}

// retireRoute closes every client connection pinned to another generation
// than next (SetUpstreamProxy).
func (t *Traffic) retireRoute(next *egressRoute) {
	t.clientAttrs.Range(func(_, v any) bool {
		ca := v.(*clientAttr)
		ca.mu.Lock()
		old := ca.route != nil && ca.route.gen != next.gen
		ca.mu.Unlock()
		if old && ca.conn != nil {
			_ = ca.conn.Close()
		}
		return true
	})
}

// SetGate installs the gate; nil turns enforcement off (isolation turned
// off). Turning it off ends every admission the gate gave (design 5.7.1),
// in this order: the gate is removed (new connections are not gated), every
// admission is invalidated (no pending admission dials from then on; a
// decision in flight is refused at its registration or, registered after
// the invalidation, by admitConn's check that a gate is installed), and
// only then are the registered connections closed.
func (t *Traffic) SetGate(g Gate) {
	if g == nil {
		had := t.gate.Swap(nil) != nil
		if n := t.flows.invalidateAndClose("isolation turned off"); n > 0 || had {
			slog.Info("[traffic] gate removed: every admission invalidated, then its connections closed", "flows", n)
		}
		return
	}
	t.gate.Store(&g)
}

func (t *Traffic) currentGate() Gate {
	if t == nil {
		return nil
	}
	if p := t.gate.Load(); p != nil {
		return *p
	}
	return nil
}

// gates reports whether a connection of attr is decided by the gate: a gate
// is installed and the owner is not the server. A connection that was not
// looked up while a gate is installed is gated (as unknown).
func gates(g Gate, attr Attribution, looked bool) bool {
	return g != nil && !(looked && attr.Class == OwnerServer)
}

// admitConn asks the gate; an attribution that was not looked up is unknown.
// An admission is registered in the connection registry (flows.go) at the
// decision, with client (the client connection, or what closes the flow;
// nil: nothing) closed by a revocation; the caller releases a.handle when the
// flow ends.
func (t *Traffic) admitConn(ctx context.Context, g Gate, kind string, attr Attribution, looked bool, dest string, viaUpstream bool, client io.Closer) (Admission, error) {
	if !looked {
		attr = Attribution{Class: OwnerUnknown, Reason: "the connection was not attributed"}
	}
	tok := t.flows.begin(attr.Scope)
	a, err := g.Admit(ctx, kind, attr, dest, viaUpstream)
	if err != nil {
		return Admission{}, err
	}
	if a.Dial == nil && a.UDP4 == nil {
		return Admission{}, errors.New("the gate admitted the connection without a way to open it")
	}
	h := t.flows.register(tok, kind, dest, a.By, client)
	if err := h.errFlow(); err != nil {
		return Admission{}, err
	}
	if t.gate.Load() == nil {
		// The gate was removed while deciding (SetGate(nil)): a handle
		// registered after the invalidation must not live on.
		h.release()
		return Admission{}, intercept.NewTargetRefusal(intercept.TargetGateUnavailable, dest, "the gate was removed while the connection was being decided")
	}
	return track(a, h), nil
}

// addFlow records the registry handle of an admission of the client
// connection for dest. The handle of an earlier admission for dest hands its
// upstream connections over (a keep-alive connection reuses them) and leaves
// the registry. On a connection already forgotten (closed) the handle is
// released and false returned.
func (ca *clientAttr) addFlow(dest string, h *flowHandle) bool {
	ca.mu.Lock()
	if ca.closed {
		ca.mu.Unlock()
		h.release()
		return false
	}
	if ca.flows == nil {
		ca.flows = map[string]*flowHandle{}
	}
	old := ca.flows[dest]
	ca.flows[dest] = h
	ca.mu.Unlock()
	if old != nil && old != h {
		h.adopt(old)
	}
	return true
}

func errClientGone(dest string) error {
	return intercept.NewTargetRefusal(intercept.TargetGateUnavailable, dest, "the client connection closed")
}

// errNoDial is returned by an admission that has no TCP dial.
var errNoDial = errors.New("the admission cannot open a TCP connection")

func (a Admission) dial(ctx context.Context, network string) (net.Conn, error) {
	if a.Dial == nil {
		return nil, errNoDial
	}
	return a.Dial(ctx, network)
}

// normAddr is the key of a destination: lower-case host without a trailing
// dot, and the port. A bare host gets defPort.
func normAddr(addr, defPort string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = addr, defPort
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	return net.JoinHostPort(host, port)
}

func hostOf(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

// refuse answers a flow with the platform refusal of err.
func refuse(f *mproxy.Flow, err error) {
	code, ok := intercept.IsTargetBlocked(err)
	if !ok {
		code = intercept.TargetGateUnavailable
	}
	f.Response = &mproxy.Response{
		StatusCode: http.StatusForbidden,
		Header: http.Header{
			"Content-Type":          {"text/plain; charset=utf-8"},
			"X-Artex-Platform-Code": {code},
			"Connection":            {"close"},
		},
		Body: []byte(err.Error() + "\n"),
	}
}

// gateFlow decides a request of the recording proxy (sink.Requestheaders).
// It returns false when the flow was refused (f.Response is set).
func (s *sink) gateFlow(f *mproxy.Flow) bool {
	g := s.t.currentGate()
	if g == nil {
		return true
	}
	cc := f.ConnContext.ClientConn
	ca := s.t.clientState(cc)
	if ca == nil {
		refuse(f, intercept.NewTargetRefusal(intercept.TargetGateUnavailable, "the proxy", "the client connection could not be attributed"))
		return false
	}
	if !gates(g, ca.attr, ca.looked) {
		return true
	}
	ctx := context.Background()
	if raw := f.Request.Raw(); raw != nil {
		ctx = raw.Context()
	}
	rt := s.t.currentRoute()
	via := rt.proxy != nil
	switch {
	case f.Request.Method == http.MethodConnect && !cc.Tls:
		dest := normAddr(f.Request.URL.Host, "443")
		if !s.t.pinRoute(ca, rt) {
			refuse(f, errRouteChanged(dest))
			return false
		}
		a, err := s.t.admitConn(ctx, g, ConnConnect, ca.attr, ca.looked, dest, via, ca.conn)
		if err == nil && !ca.addFlow(dest, a.handle) {
			err = errClientGone(dest)
		}
		if err == nil && !s.t.pinRoute(ca, rt) {
			err = errRouteChanged(dest)
		}
		if err != nil {
			refuse(f, err)
			return false
		}
		a.route = rt
		ca.mu.Lock()
		ca.connectDest, ca.connect = dest, &a
		ca.mu.Unlock()
		return true
	case cc.Tls:
		// Inside an intercepted tunnel: the request must stay on the
		// CONNECT's host and port, and on the CONNECT's route.
		if err := s.sameTunnelTarget(f, ca); err != nil {
			refuse(f, err)
			return false
		}
		if !s.t.pinRoute(ca, rt) {
			refuse(f, errRouteChanged(hostPort(f.Request.URL)))
			return false
		}
		return true
	}
	if f.Request.URL == nil {
		refuse(f, intercept.NewTargetRefusal(intercept.TargetGateUnavailable, "the request", "the request has no URL"))
		return false
	}
	dest := normAddr(hostPort(f.Request.URL), "80")
	if !s.t.pinRoute(ca, rt) {
		refuse(f, errRouteChanged(dest))
		return false
	}
	a, err := s.t.admitConn(ctx, g, ConnHTTP, ca.attr, ca.looked, dest, via, ca.conn)
	if err == nil && !ca.addFlow(dest, a.handle) {
		err = errClientGone(dest)
	}
	if err == nil && !s.t.pinRoute(ca, rt) {
		err = errRouteChanged(dest)
	}
	if err != nil {
		refuse(f, err)
		return false
	}
	a.route = rt
	ca.mu.Lock()
	if ca.http == nil {
		ca.http = map[string]Admission{}
	}
	ca.http[dest] = a
	ca.mu.Unlock()
	// go-mitmproxy reuses the connection's ServerConn for every later
	// plain-HTTP request, whatever its host: a request for another
	// destination gets a connection of its own (dialed by the hook with this
	// admission), never the earlier destination's.
	if sc := f.ConnContext.ServerConn; sc != nil && normAddr(sc.Address, "80") != dest {
		f.UseSeparateClient = true
	}
	return true
}

// sameTunnelTarget checks a request inside an intercepted CONNECT tunnel
// against the CONNECT target: its URL (absolute URI or Host header), its Host
// header and the TLS server name the client asked for.
func (s *sink) sameTunnelTarget(f *mproxy.Flow, ca *clientAttr) error {
	ca.mu.Lock()
	dest := ca.connectDest
	ca.mu.Unlock()
	if dest == "" {
		return intercept.NewTargetRefusal(intercept.TargetGateUnavailable, "the tunnel", "the tunnel has no admitted CONNECT target")
	}
	mismatch := func(what, got string) error {
		return intercept.NewTargetRefusal(intercept.TargetRuleBlocked, got,
			"the request inside the tunnel to "+dest+" names another target in its "+what+"; open a new connection to that target")
	}
	if f.Request.URL != nil {
		if got := normAddr(hostPort(f.Request.URL), "443"); got != dest {
			return mismatch("URL", got)
		}
	}
	if raw := f.Request.Raw(); raw != nil && raw.Host != "" {
		if got := normAddr(raw.Host, "443"); got != dest {
			return mismatch("Host header", got)
		}
	}
	if h := f.Request.Header.Get("Host"); h != "" {
		if got := normAddr(h, "443"); got != dest {
			return mismatch("Host header", got)
		}
	}
	if sc := f.ConnContext.ServerConn; sc != nil {
		if st := sc.TlsState(); st != nil && st.ServerName != "" && !sameHost(st.ServerName, hostOf(dest)) {
			return mismatch("TLS server name", st.ServerName)
		}
	}
	return nil
}

func sameHost(a, b string) bool {
	norm := func(h string) string { return strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".") }
	return norm(a) == norm(b)
}

// TlsEstablishedServer closes an intercepted tunnel whose client asked, in
// its TLS server name, for another host than the CONNECT target: no request
// goes over it (each request is also checked in gateFlow).
func (s *sink) TlsEstablishedServer(c *mproxy.ConnContext) {
	if s.t == nil || s.t.currentGate() == nil || c == nil || c.ServerConn == nil {
		return
	}
	v, ok := s.t.clientAttrs.Load(c.ClientConn.Id)
	if !ok {
		return
	}
	ca := v.(*clientAttr)
	if !gates(s.t.currentGate(), ca.attr, ca.looked) {
		return
	}
	ca.mu.Lock()
	dest := ca.connectDest
	ca.mu.Unlock()
	st := c.ServerConn.TlsState()
	if dest == "" || (st != nil && st.ServerName != "" && !sameHost(st.ServerName, hostOf(dest))) {
		if c.ServerConn.Conn != nil {
			_ = c.ServerConn.Conn.Close()
		}
	}
}

// upstreamDial is go-mitmproxy's dial hook: every direct upstream
// connection of the recording proxy. Without a gate, and for the server's
// own connections, it is a plain dial (as before the hook existed).
func (t *Traffic) upstreamDial(ctx context.Context, connCtx *mproxy.ConnContext, network, addr string) (net.Conn, error) {
	g := t.currentGate()
	if g == nil {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	if connCtx == nil {
		return nil, intercept.NewTargetRefusal(intercept.TargetGateUnavailable, addr, "the upstream connection belongs to no client connection")
	}
	ca := t.clientState(connCtx.ClientConn)
	if ca == nil {
		return nil, intercept.NewTargetRefusal(intercept.TargetGateUnavailable, addr, "the client connection could not be attributed")
	}
	if !gates(g, ca.attr, ca.looked) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	adm, kind, key := ca.admissionFor(addr)
	rt := t.currentRoute()
	if adm != nil {
		// A direct dial for an admission of another generation, or of a
		// route through the egress proxy (a name-only pin): refused.
		if adm.route == nil || adm.route.gen != rt.gen || adm.route.proxy != nil {
			return nil, errRouteChanged(key)
		}
		return adm.dial(ctx, network)
	}
	// A destination no request admitted (an addon rewrote the host, a
	// WebSocket inside a tunnel): decided here, for the direct route only.
	if rt.proxy != nil || !t.onRoute(ca, rt) {
		return nil, errRouteChanged(key)
	}
	a, err := t.admitConn(ctx, g, kind, ca.attr, ca.looked, key, false, ca.conn)
	if err == nil && !ca.addFlow(key, a.handle) {
		err = errClientGone(key)
	}
	if err == nil && !t.onRoute(ca, rt) {
		err = errRouteChanged(key)
	}
	if err != nil {
		return nil, err
	}
	return a.dial(ctx, network)
}

// admissionFor returns the admission of the client connection for addr
// (host:port of an upstream connection), with the listener kind and the
// normalised key a new decision for it would use.
func (ca *clientAttr) admissionFor(addr string) (*Admission, string, string) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	kind, def := ConnHTTP, "80"
	if ca.connectDest != "" {
		kind, def = ConnConnect, "443"
	}
	key := normAddr(addr, def)
	if ca.connect != nil && key == ca.connectDest {
		a := *ca.connect
		return &a, kind, key
	}
	if a, ok := ca.http[key]; ok {
		return &a, kind, key
	}
	return nil, kind, key
}

// upstreamProxy is go-mitmproxy's upstream proxy lookup: for every upstream
// connection, and for every request of a separate client (whose pool it
// thereby keys), it chooses between the global egress proxy and a direct
// dial (then through upstreamDial). Ungated connections get the current
// route. A gated one gets its admission's route, or an error when the route
// changed since the admission; a destination no request admitted is decided
// here when the route goes through the egress proxy (a direct one is decided
// by the dial hook).
func (t *Traffic) upstreamProxy(req *http.Request) (*url.URL, error) {
	rt := t.currentRoute()
	g := t.currentGate()
	if g == nil || req == nil {
		return rt.proxy, nil
	}
	addr := ""
	if req.URL != nil {
		addr = upstreamAddr(req.URL)
	}
	connCtx := mproxy.ConnContextOf(req.Context())
	if connCtx == nil {
		return nil, intercept.NewTargetRefusal(intercept.TargetGateUnavailable, addr, "the upstream connection belongs to no client connection")
	}
	ca := t.clientState(connCtx.ClientConn)
	if ca == nil {
		return nil, intercept.NewTargetRefusal(intercept.TargetGateUnavailable, addr, "the client connection could not be attributed")
	}
	if !gates(g, ca.attr, ca.looked) {
		return rt.proxy, nil
	}
	adm, kind, key := ca.admissionFor(addr)
	if adm != nil {
		if adm.route == nil || adm.route.gen != rt.gen {
			return nil, errRouteChanged(key)
		}
		// Through the egress proxy the library dials (not the admission):
		// a revoked admission is refused here.
		if err := adm.handle.errFlow(); err != nil {
			return nil, err
		}
		return adm.route.proxy, nil
	}
	if rt.proxy == nil {
		return nil, nil
	}
	if !t.onRoute(ca, rt) {
		return nil, errRouteChanged(key)
	}
	a, err := t.admitConn(req.Context(), g, kind, ca.attr, ca.looked, key, true, ca.conn)
	if err != nil {
		return nil, err
	}
	if !ca.addFlow(key, a.handle) {
		return nil, errClientGone(key)
	}
	if !t.onRoute(ca, rt) {
		return nil, errRouteChanged(key)
	}
	return rt.proxy, nil
}

// upstreamAddr is host:port of an upstream request URL (go-mitmproxy's
// canonical address: the scheme's port when the URL has none).
func upstreamAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" || u.Scheme == "wss" {
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}
