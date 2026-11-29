package traffic

import (
	"context"
	"errors"
	"net"
	"net/http"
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
}

// SetGate installs the gate; nil turns enforcement off.
func (t *Traffic) SetGate(g Gate) {
	if g == nil {
		t.gate.Store(nil)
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
func admitConn(ctx context.Context, g Gate, kind string, attr Attribution, looked bool, dest string, viaUpstream bool) (Admission, error) {
	if !looked {
		attr = Attribution{Class: OwnerUnknown, Reason: "the connection was not attributed"}
	}
	a, err := g.Admit(ctx, kind, attr, dest, viaUpstream)
	if err != nil {
		return Admission{}, err
	}
	if a.Dial == nil && a.UDP4 == nil {
		return Admission{}, errors.New("the gate admitted the connection without a way to open it")
	}
	return a, nil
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
	via := s.t.upstream.Load() != nil
	switch {
	case f.Request.Method == http.MethodConnect && !cc.Tls:
		dest := normAddr(f.Request.URL.Host, "443")
		a, err := admitConn(ctx, g, ConnConnect, ca.attr, ca.looked, dest, via)
		if err != nil {
			refuse(f, err)
			return false
		}
		ca.mu.Lock()
		ca.connectDest, ca.connect = dest, &a
		ca.mu.Unlock()
		return true
	case cc.Tls:
		// Inside an intercepted tunnel: the request must stay on the
		// CONNECT's host and port.
		if err := s.sameTunnelTarget(f, ca); err != nil {
			refuse(f, err)
			return false
		}
		return true
	}
	if f.Request.URL == nil {
		refuse(f, intercept.NewTargetRefusal(intercept.TargetGateUnavailable, "the request", "the request has no URL"))
		return false
	}
	dest := normAddr(hostPort(f.Request.URL), "80")
	a, err := admitConn(ctx, g, ConnHTTP, ca.attr, ca.looked, dest, via)
	if err != nil {
		refuse(f, err)
		return false
	}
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
	ca.mu.Lock()
	kind, def := ConnHTTP, "80"
	if ca.connectDest != "" {
		kind, def = ConnConnect, "443"
	}
	key := normAddr(addr, def)
	var adm *Admission
	if ca.connect != nil && key == ca.connectDest {
		adm = ca.connect
	} else if a, ok := ca.http[key]; ok {
		adm = &a
	}
	ca.mu.Unlock()
	if adm == nil {
		// A destination no request admitted (an addon rewrote the host, a
		// WebSocket inside a tunnel): decided here.
		a, err := admitConn(ctx, g, kind, ca.attr, ca.looked, key, false)
		if err != nil {
			return nil, err
		}
		adm = &a
	}
	return adm.dial(ctx, network)
}
