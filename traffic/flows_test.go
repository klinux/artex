package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Connection registry (flows.go, design 5.7.1, P2c-1): a revocation of a
// scope closes its open flows on every path, an admission revoked before its
// dial is refused there, other scopes are untouched, and nothing stays
// registered after the flows end.

var (
	scope7 = db.TargetScopeRef{TaskID: 7}
	scope8 = db.TargetScopeRef{TaskID: 8}
)

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitNoFlows(t *testing.T, tr *Traffic) {
	t.Helper()
	waitUntil(t, "an empty registry", func() bool { return tr.flows.count() == 0 })
}

func setAttr(fa *fakeAttributor, a Attribution) {
	fa.mu.Lock()
	fa.attr = a
	fa.mu.Unlock()
}

// closedSoon reports whether r reports EOF or a reset within a few seconds
// (not a timeout).
func closedSoon(c net.Conn, r io.Reader) bool {
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := r.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

type countCloser struct{ n atomic.Int32 }

func (c *countCloser) Close() error { c.n.Add(1); return nil }

func TestFlowRegistryHandle(t *testing.T) {
	var r flowRegistry
	ca, cb := &countCloser{}, &countCloser{}
	ha := r.register(r.begin(scope7), ConnHTTP, "a:80", AdmittedBy{}, ca)
	hb := r.register(r.begin(scope8), ConnHTTP, "b:80", AdmittedBy{}, cb)
	up := &countCloser{}
	if err := ha.attach(up); err != nil || r.count() != 2 {
		t.Fatalf("attach %v count %d", err, r.count())
	}
	if n := r.revokeWhere(scope7, nil, "test"); n != 1 {
		t.Fatalf("revoked %d", n)
	}
	if ca.n.Load() != 1 || up.n.Load() != 1 || cb.n.Load() != 0 || !hb.live() || ha.errFlow() == nil {
		t.Fatalf("closes a=%d up=%d b=%d", ca.n.Load(), up.n.Load(), cb.n.Load())
	}
	late := &countCloser{}
	if err := ha.attach(late); err == nil || late.n.Load() != 1 {
		t.Fatalf("attach after revocation: %v, closed %d", err, late.n.Load())
	}
	// A decision in flight across a revocation is revoked from birth.
	tok := r.begin(scope8)
	r.revokeWhere(scope8, func(FlowInfo) bool { return false }, "test")
	cc := &countCloser{}
	if h := r.register(tok, ConnHTTP, "c:80", AdmittedBy{}, cc); h.errFlow() == nil || r.count() != 1 {
		t.Fatal("an admission decided across a revocation is live")
	}
	if !hb.live() {
		t.Fatal("a predicate that matched nothing revoked an entry")
	}
	// A tracked admission revoked before its dial does not dial.
	var dials atomic.Int32
	h := r.register(r.begin(scope8), ConnSOCKSTCP, "d:1", AdmittedBy{}, nil)
	a := track(Admission{Dial: func(context.Context, string) (net.Conn, error) { dials.Add(1); return nil, io.EOF }}, h)
	r.revokeWhere(scope8, nil, "test")
	if _, err := a.Dial(context.Background(), "tcp"); err == nil || dials.Load() != 0 {
		t.Fatalf("revoked admission dialled: %v %d", err, dials.Load())
	}
	// Release leaves the registry without closing anything.
	cr := &countCloser{}
	hr := r.register(r.begin(scope7), ConnHTTP, "e:80", AdmittedBy{}, cr)
	hr.release()
	if r.count() != 0 || cr.n.Load() != 0 || hr.errFlow() == nil {
		t.Fatalf("release: count %d closed %d", r.count(), cr.n.Load())
	}
}

// tunnel opens a CONNECT tunnel to dest through the recording proxy.
func tunnel(t *testing.T, tr *Traffic, dest string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, br := dialProxy(t, tr)
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", dest, dest)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT %s: %v %v", dest, resp, err)
	}
	return c, br
}

// tlsGet sends one keep-alive GET over a TLS client connection.
func tlsGet(tc *tls.Conn, br *bufio.Reader, host string) (int, error) {
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

// mitmFlow opens a flow of the current attribution on one recording-proxy
// path and makes one request on it; get makes another.
type mitmFlow struct {
	conn net.Conn
	r    io.Reader
	get  func() (int, error)
}

func openMITMFlow(t *testing.T, tr *Traffic, path string) mitmFlow {
	t.Helper()
	switch path {
	case "http":
		c, br := dialProxy(t, tr)
		get := func() (int, error) {
			code, _, _, err := rawGet(c, br, "http://app.test/", "app.test")
			return code, err
		}
		if code, err := get(); err != nil || code != 200 {
			t.Fatalf("http: %d %v", code, err)
		}
		return mitmFlow{c, br, get}
	default: // "intercept", "passthrough"
		c, _ := tunnel(t, tr, "app.test:443")
		tc := tls.Client(c, &tls.Config{ServerName: "app.test", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		br := bufio.NewReader(tc)
		get := func() (int, error) { return tlsGet(tc, br, "app.test") }
		if code, err := get(); err != nil || code != 200 {
			t.Fatalf("%s: %d %v", path, code, err)
		}
		return mitmFlow{c, br, get}
	}
}

// An open flow of the recording proxy (plain-HTTP keep-alive, intercepted
// and passthrough CONNECT) is closed by its scope's revocation; another
// scope's flow keeps working; the registry is empty once both closed.
func TestFlowsMITMRevokeOpen(t *testing.T) {
	for _, path := range []string{"http", "intercept", "passthrough"} {
		t.Run(path, func(t *testing.T) {
			tr, fa, g := gatedProxy(t, taskAttr(7))
			app := newCountingServer(t, "app", path != "http")
			g.permit("app.test:80", app.addr())
			g.permit("app.test:443", app.addr())
			if path == "passthrough" {
				tr.pass.Store("app.test", time.Now().Add(time.Hour))
			}
			f7 := openMITMFlow(t, tr, path)
			setAttr(fa, taskAttr(8))
			f8 := openMITMFlow(t, tr, path)
			if n := len(tr.Flows(scope7)); n != 1 {
				t.Fatalf("task 7 flows %v", tr.Flows(scope7))
			}
			if n := tr.RevokeScope(scope7, "task 7 stopped"); n != 1 {
				t.Fatalf("revoked %d", n)
			}
			if !closedSoon(f7.conn, f7.r) {
				t.Fatal("the revoked flow stayed open")
			}
			if code, err := f7.get(); err == nil && code == 200 {
				t.Fatal("a request went through on the revoked flow")
			}
			if code, err := f8.get(); err != nil || code != 200 {
				t.Fatalf("task 8's flow after task 7's revocation: %d %v", code, err)
			}
			if len(tr.Flows(scope7)) != 0 || len(tr.Flows(scope8)) != 1 {
				t.Fatalf("flows 7 %v 8 %v", tr.Flows(scope7), tr.Flows(scope8))
			}
			f8.conn.Close()
			waitNoFlows(t, tr)
		})
	}
}

// revokeAddon revokes scope7 in Requestheaders (after the gate's decision:
// added after the sink) for a CONNECT, or in Request (before the upstream
// connection) for any other request, once.
type revokeAddon struct {
	mproxy.BaseAddon
	tr      *Traffic
	connect bool
	once    sync.Once
}

func (a *revokeAddon) Requestheaders(f *mproxy.Flow) {
	if a.connect && f.Request.Method == http.MethodConnect {
		a.once.Do(func() { a.tr.RevokeScope(scope7, "test") })
	}
}

func (a *revokeAddon) Request(f *mproxy.Flow) {
	if !a.connect {
		a.once.Do(func() { a.tr.RevokeScope(scope7, "test") })
	}
}

// A pending admission (decided, not dialled yet) revoked before its dial is
// refused at the dial: nothing is dialled and nothing reaches the target.
func TestFlowsMITMPendingRefusedAtDial(t *testing.T) {
	for _, path := range []string{"http", "intercept", "passthrough"} {
		t.Run(path, func(t *testing.T) {
			prev := egress.CurrentProfile()
			t.Cleanup(func() { egress.SetProfile(prev) })
			egress.SetProfile(egress.Profile{Name: "off"})
			// An intercepted tunnel dials its upstream at the client's TLS
			// handshake, a passthrough one right after the CONNECT: both are
			// revoked right after the CONNECT's decision; a plain-HTTP
			// request before its upstream connection (Request phase).
			ra := &revokeAddon{connect: path != "http"}
			tr, _, _ := startProxy(t, ra)
			ra.tr = tr
			tr.SetAttributor(&fakeAttributor{attr: taskAttr(7)})
			g := newFakeGate()
			tr.SetGate(g)
			app := newCountingServer(t, "app", path != "http")
			g.permit("app.test:80", app.addr())
			g.permit("app.test:443", app.addr())
			if path == "passthrough" {
				tr.pass.Store("app.test", time.Now().Add(time.Hour))
			}
			switch path {
			case "http":
				c, br := dialProxy(t, tr)
				if code, _, _, err := rawGet(c, br, "http://app.test/", "app.test"); err == nil && code == 200 {
					t.Fatal("the revoked request went through")
				}
			case "intercept", "passthrough":
				c, br := dialProxy(t, tr)
				fmt.Fprintf(c, "CONNECT app.test:443 HTTP/1.1\r\nHost: app.test:443\r\n\r\n")
				if resp, err := http.ReadResponse(br, nil); err == nil && resp.StatusCode == 200 {
					t.Fatal("the revoked CONNECT was established")
				}
			}
			calls, dials := g.snapshot()
			if len(calls) != 1 || len(dials) != 0 || app.hits.Load() != 0 {
				t.Fatalf("calls %v dials %v hits %d", calls, dials, app.hits.Load())
			}
			waitNoFlows(t, tr)
		})
	}
}

// The owner's case: the client gets its admission, then trickles its body;
// the revocation comes meanwhile. Nothing is dialled.
func TestFlowsMITMSlowBodyRevoked(t *testing.T) {
	tr, _, g := gatedProxy(t, taskAttr(7))
	app := newCountingServer(t, "app", false)
	g.permit("app.test:80", app.addr())
	c, br := dialProxy(t, tr)
	fmt.Fprintf(c, "POST http://app.test/ HTTP/1.1\r\nHost: app.test\r\nContent-Length: 10\r\n\r\nhello")
	waitUntil(t, "the decision", func() bool { calls, _ := g.snapshot(); return len(calls) == 1 })
	tr.RevokeScope(scope7, "task 7 stopped")
	_, _ = io.WriteString(c, "world")
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if resp, err := http.ReadResponse(br, nil); err == nil && resp.StatusCode == 200 {
		t.Fatal("the request went through after the revocation")
	}
	if _, dials := g.snapshot(); len(dials) != 0 || app.hits.Load() != 0 {
		t.Fatalf("dials %v hits %d", dials, app.hits.Load())
	}
	waitNoFlows(t, tr)
}

// revokingGate revokes the scope while deciding (the decision in flight).
type revokingGate struct {
	*fakeGate
	tr     *Traffic
	revoke atomic.Bool
}

func (g *revokingGate) Admit(ctx context.Context, kind string, attr Attribution, dest string, via bool) (Admission, error) {
	a, err := g.fakeGate.Admit(ctx, kind, attr, dest, via)
	if g.revoke.Load() {
		g.tr.RevokeScope(attr.Scope, "test")
	}
	return a, err
}

func socksTraffic(t *testing.T) (*Traffic, *fakeAttributor, *revokingGate) {
	t.Helper()
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	fa := &fakeAttributor{attr: taskAttr(7), udpOwner: func(netip.AddrPort, netip.AddrPort) (uint32, error) { return 20001, nil }}
	tr.SetAttributor(fa)
	g := &revokingGate{fakeGate: newFakeGate(), tr: tr}
	tr.SetGate(g)
	return tr, fa, g
}

func echoOnce(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(msg))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != msg {
		t.Fatalf("echo %q %v", b, err)
	}
}

// startStreamEcho echoes every TCP connection without closing it.
func startStreamEcho(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln
}

// SOCKS5 CONNECT and the transparent listener: an open stream is closed by
// its scope's revocation, another scope's is untouched; a decision revoked
// in flight is refused and dials nothing; the registry ends empty.
func TestFlowsStreams(t *testing.T) {
	for _, path := range []string{"socks", "transparent"} {
		t.Run(path, func(t *testing.T) {
			tr, fa, g := socksTraffic(t)
			echo := startStreamEcho(t)
			echoAddr := echo.Addr().(*net.TCPAddr)
			var open func() (net.Conn, bool)
			switch path {
			case "socks":
				g.permit("app.test:7", echoAddr.String())
				addr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0"})
				if err != nil {
					t.Fatal(err)
				}
				open = func() (net.Conn, bool) {
					c, rep := socks5DialNoAuth(t, addr, "app.test", 7)
					return c, rep == socks5RepSuccess
				}
			case "transparent":
				g.permit(echoAddr.String(), echoAddr.String())
				addr, err := tr.StartTransparentTCP(TransparentTCPConfig{Addr: "127.0.0.1:0",
					origDst: func(net.Conn) (net.IP, int, error) { return echoAddr.IP.To4(), echoAddr.Port, nil }})
				if err != nil {
					t.Fatal(err)
				}
				open = func() (net.Conn, bool) {
					c, err := net.Dial("tcp4", addr)
					if err != nil {
						t.Fatal(err)
					}
					_ = c.SetDeadline(time.Now().Add(3 * time.Second))
					if _, err := io.WriteString(c, "x"); err != nil {
						return c, false
					}
					b := make([]byte, 1)
					_, err = io.ReadFull(c, b)
					return c, err == nil
				}
			}
			c7, ok := open()
			if !ok {
				t.Fatal("task 7's stream was refused")
			}
			echoOnce(t, c7, "a")
			setAttr(fa, taskAttr(8))
			c8, ok := open()
			if !ok {
				t.Fatal("task 8's stream was refused")
			}
			waitUntil(t, "two flows", func() bool { return tr.flows.count() == 2 })
			if n := tr.RevokeScope(scope7, "task 7 stopped"); n != 1 {
				t.Fatalf("revoked %d", n)
			}
			if !closedSoon(c7, c7) {
				t.Fatal("the revoked stream stayed open")
			}
			echoOnce(t, c8, "b")
			c8.Close()
			c7.Close()
			waitNoFlows(t, tr)

			// Revoked while being decided: refused, nothing dialled.
			_, before := g.snapshot()
			g.revoke.Store(true)
			if c, ok := open(); ok {
				c.Close()
				t.Fatal("a stream revoked while being decided went through")
			}
			if _, dials := g.snapshot(); len(dials) != len(before) {
				t.Fatalf("dialled after the revocation: %v", dials[len(before):])
			}
			waitNoFlows(t, tr)
		})
	}
}

// SOCKS5 UDP: an association with an admitted destination is closed by its
// scope's revocation (control connection and relay); another scope's keeps
// relaying; a datagram revoked while being decided is not sent; the registry
// ends empty.
func TestFlowsSOCKSUDP(t *testing.T) {
	tr, fa, g := socksTraffic(t)
	echo, hits := startUDPEchoServer(t, "127.0.0.1:0")
	g.permit("app.test:53", echo.LocalAddr().String())
	proxyAddr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0", EnableUDP: true})
	if err != nil {
		t.Fatal(err)
	}
	type assoc struct {
		ctrl  net.Conn
		relay *net.UDPAddr
		cli   *net.UDPConn
	}
	open := func() assoc {
		ctrl, relay, rep := socks5UDPAssociate(t, proxyAddr, true, socks5AtypIPv4, "0.0.0.0", 0)
		if rep != socks5RepSuccess {
			t.Fatalf("rep 0x%02x", rep)
		}
		cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cli.Close(); ctrl.Close() })
		return assoc{ctrl, relay, cli}
	}
	send := func(a assoc) bool {
		host := "app.test"
		pkt := append([]byte{0, 0, 0, socks5AtypDomain, byte(len(host))}, host...)
		pkt = append(pkt, 0, 53, 'q')
		if _, err := a.cli.WriteToUDP(pkt, a.relay); err != nil {
			return false
		}
		_ = a.cli.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _, err := a.cli.ReadFromUDP(make([]byte, 512))
		return err == nil
	}
	a7 := open()
	if !send(a7) {
		t.Fatal("task 7's datagram was not relayed")
	}
	setAttr(fa, taskAttr(8))
	a8 := open()
	if !send(a8) {
		t.Fatal("task 8's datagram was not relayed")
	}
	if n := tr.RevokeScope(scope7, "task 7 stopped"); n != 1 {
		t.Fatalf("revoked %d", n)
	}
	if !closedSoon(a7.ctrl, a7.ctrl) {
		t.Fatal("the revoked association's control connection stayed open")
	}
	if send(a7) {
		t.Fatal("the revoked association still relays")
	}
	if !send(a8) {
		t.Fatal("task 8's association stopped relaying")
	}
	// A datagram revoked while being decided is not sent.
	sent := hits.Load()
	g.revoke.Store(true)
	if send(a8) || hits.Load() != sent {
		t.Fatal("a datagram revoked while being decided was sent")
	}
	a8.ctrl.Close()
	waitNoFlows(t, tr)
	if calls, _ := g.snapshot(); !strings.Contains(fmt.Sprint(calls), "socks-udp task 8") {
		t.Fatalf("calls %v", calls)
	}
}

// A keep-alive connection re-admitted many times keeps one client and its
// upstream connections: adopt does not re-transfer the client every new
// admission registers again, so the handle stays bounded and a revocation
// closes the client once (review of #27: 100 admissions held 101 closers,
// each adoption copied a growing list, and the client was closed 100 times).
func TestFlowHandleKeepAliveAdoptBounded(t *testing.T) {
	var r flowRegistry
	client, up := &countCloser{}, &countCloser{}
	h := r.register(r.begin(scope7), ConnHTTP, "a:80", AdmittedBy{}, client)
	if err := h.attach(up); err != nil {
		t.Fatal(err)
	}
	const admissions = 100
	for i := 0; i < admissions; i++ {
		next := r.register(r.begin(scope7), ConnHTTP, "a:80", AdmittedBy{}, client)
		next.adopt(h)
		h = next
	}
	h.mu.Lock()
	nUp, hasClient := len(h.upstream), h.client != nil
	h.mu.Unlock()
	if nUp != 1 || !hasClient {
		t.Fatalf("after %d admissions: %d upstream, client held %v; want 1 upstream and the client", admissions, nUp, hasClient)
	}
	if n := r.count(); n != 1 {
		t.Fatalf("registry holds %d handles, want 1", n)
	}
	if n := r.revokeWhere(scope7, nil, "test"); n != 1 {
		t.Fatalf("revoked %d", n)
	}
	if c, u := client.n.Load(), up.n.Load(); c != 1 || u != 1 {
		t.Fatalf("revocation closed the client %d time(s) and the upstream %d time(s); want 1 and 1", c, u)
	}
}
