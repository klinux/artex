package traffic

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Route immutability between the gate's decision and the upstream connection
// (gate.go): an admission holds only for the egress route it was decided for.

// fakeEgressProxy is a CONNECT proxy standing for the global egress proxy: it
// counts its tunnels and connects every one to the address to.
type fakeEgressProxy struct {
	ln      net.Listener
	to      string
	tunnels atomic.Int64
}

func newFakeEgressProxy(t *testing.T, to string) *fakeEgressProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeEgressProxy{ln: ln, to: to}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *fakeEgressProxy) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	p.tunnels.Add(1)
	up, err := net.Dial("tcp", p.to)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	go func() { _, _ = io.Copy(up, br); _ = up.Close() }()
	_, _ = io.Copy(c, up)
}

func (p *fakeEgressProxy) url() string { return "http://" + p.ln.Addr().String() }

// viaGate is the fake gate recording, for each decision, whether it was asked
// for the route through the egress proxy; onAdmit runs after each decision.
type viaGate struct {
	*fakeGate
	mu      sync.Mutex
	via     []bool
	onAdmit func()
}

func (g *viaGate) Admit(ctx context.Context, kind string, attr Attribution, dest string, viaUpstream bool) (Admission, error) {
	a, err := g.fakeGate.Admit(ctx, kind, attr, dest, viaUpstream)
	g.mu.Lock()
	g.via = append(g.via, viaUpstream)
	f := g.onAdmit
	g.mu.Unlock()
	if f != nil {
		f()
	}
	return a, err
}

func (g *viaGate) vias() []bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]bool(nil), g.via...)
}

// onRequest runs f in the Request phase of every flow: after the gate's
// decision (Requestheaders), before the upstream connection.
type onRequest struct {
	mproxy.BaseAddon
	mu sync.Mutex
	f  func()
}

func (a *onRequest) Request(*mproxy.Flow) {
	a.mu.Lock()
	f := a.f
	a.f = nil
	a.mu.Unlock()
	if f != nil {
		f()
	}
}

func (a *onRequest) set(f func()) {
	a.mu.Lock()
	a.f = f
	a.mu.Unlock()
}

func routeProxy(t *testing.T) (*Traffic, *viaGate, *onRequest) {
	t.Helper()
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	hook := &onRequest{}
	tr, _, _ := startProxy(t, hook)
	tr.SetAttributor(&fakeAttributor{attr: taskAttr(7), byPort: map[uint16]Attribution{}})
	g := &viaGate{fakeGate: newFakeGate()}
	tr.SetGate(g)
	return tr, g, hook
}

// storeRoute switches the route without retiring the connections of the old
// one (what a SetUpstreamProxy racing with a request amounts to).
func storeRoute(t *testing.T, tr *Traffic, raw string) {
	t.Helper()
	var r egressRoute
	r.gen = tr.currentRoute().gen + 1
	if raw != "" {
		u, err := ValidateProxyURL(raw)
		if err != nil {
			t.Fatal(err)
		}
		r.proxy = u
	}
	tr.route.Store(&r)
}

// The route changes after the decision, before the upstream connection: the
// connection is not opened, neither on the new route nor with the old
// decision, in both directions (direct -> egress proxy, and a name-only
// admission through the egress proxy -> direct), whether the switch retires
// the connection (SetUpstreamProxy) or not.
func TestGateRouteSwitchBetweenAdmitAndDial(t *testing.T) {
	for _, tc := range []struct {
		name        string
		viaFirst    bool
		viaSetter   bool
		wantVia     bool
		wantRefusal bool
	}{
		{name: "direct to proxy, setter", viaSetter: true},
		{name: "direct to proxy, racing store"},
		{name: "proxy to direct, setter", viaFirst: true, viaSetter: true, wantVia: true},
		{name: "proxy to direct, racing store", viaFirst: true, wantVia: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, g, hook := routeProxy(t)
			app := newCountingServer(t, "app", false)
			ep := newFakeEgressProxy(t, app.addr())
			g.permit("app.test:80", app.addr())
			from, to := "", ep.url()
			if tc.viaFirst {
				from, to = ep.url(), ""
			}
			if err := tr.SetUpstreamProxy(from); err != nil {
				t.Fatal(err)
			}
			hook.set(func() {
				if tc.viaSetter {
					if err := tr.SetUpstreamProxy(to); err != nil {
						t.Error(err)
					}
					return
				}
				storeRoute(t, tr, to)
			})
			// One raw connection: no client retry on another connection.
			c, br := dialProxy(t, tr)
			code, body, _, err := rawGet(c, br, "http://app.test/x", "app.test")
			if err == nil && code == 200 {
				t.Fatalf("the request went through after the route changed: %d %q", code, body)
			}
			if !tc.viaSetter && code != http.StatusBadGateway {
				t.Errorf("racing store: %d %q %v, want 502", code, body, err)
			}
			if v := g.vias(); len(v) != 1 || v[0] != tc.wantVia {
				t.Errorf("decisions (via the egress proxy): %v, want [%v]", v, tc.wantVia)
			}
			if _, dials := g.snapshot(); len(dials) != 0 {
				t.Errorf("the admission dialled after the route changed: %v", dials)
			}
			if n := ep.tunnels.Load(); n != 0 {
				t.Errorf("the egress proxy got %d tunnels after the route changed", n)
			}
			if n := app.hits.Load(); n != 0 {
				t.Errorf("the target got %d requests", n)
			}
		})
	}
}

// A route switch while the gate decides: the decision is for the old route,
// the request is refused with the platform code and nothing is dialled.
func TestGateRouteSwitchDuringAdmit(t *testing.T) {
	tr, g, _ := routeProxy(t)
	app := newCountingServer(t, "app", false)
	ep := newFakeEgressProxy(t, app.addr())
	g.permit("app.test:80", app.addr())
	var once sync.Once
	g.onAdmit = func() { once.Do(func() { storeRoute(t, tr, ep.url()) }) }
	c := proxyClient(t, tr, tr.ProxyAddr())
	code, body, hdr, err := doGet(c, "http://app.test/x", nil)
	if err != nil || code != 403 || hdr.Get("X-Artex-Platform-Code") != intercept.TargetGateUnavailable || !strings.Contains(body, "egress route") {
		t.Fatalf("switch during the decision: %d %q %v %v", code, body, hdr, err)
	}
	if _, dials := g.snapshot(); len(dials) != 0 || ep.tunnels.Load() != 0 || app.hits.Load() != 0 {
		t.Fatalf("dialled: %v, tunnels %d, hits %d", dials, ep.tunnels.Load(), app.hits.Load())
	}
}

// dialProxy opens a raw client connection to the recording proxy.
func dialProxy(t *testing.T, tr *Traffic) (net.Conn, *bufio.Reader) {
	t.Helper()
	u, err := url.Parse(tr.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	pc := &proxyConn{Conn: c}
	if u.User != nil {
		pw, _ := u.User.Password()
		pc.auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pw))
	}
	return pc, bufio.NewReader(c)
}

// proxyConn is a raw client connection with its proxy credentials.
type proxyConn struct {
	net.Conn
	auth string
}

// rawGet sends one keep-alive request on c and reads its answer.
func rawGet(c net.Conn, br *bufio.Reader, u, host string) (int, string, http.Header, error) {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	hdr := "Host: " + host + "\r\n"
	if pc, ok := c.(*proxyConn); ok && pc.auth != "" {
		hdr += "Proxy-Authorization: " + pc.auth + "\r\n"
	}
	if _, err := io.WriteString(c, "GET "+u+" HTTP/1.1\r\n"+hdr+"\r\n"); err != nil {
		return 0, "", nil, err
	}
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		return 0, "", nil, err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), res.Header, nil
}

// Two keep-alive requests to the same host on one client connection with a
// route switch between them: the second never reuses the first's upstream
// connection. SetUpstreamProxy closes the client connection; without it (a
// racing switch) the second request is refused. A new client connection is
// decided for the new route and goes through the egress proxy.
func TestGateRouteSwitchKeepAlive(t *testing.T) {
	for _, viaSetter := range []bool{true, false} {
		name := "racing store"
		if viaSetter {
			name = "setter"
		}
		t.Run(name, func(t *testing.T) {
			tr, g, _ := routeProxy(t)
			app := newCountingServer(t, "app", false)
			ep := newFakeEgressProxy(t, app.addr())
			g.permit("app.test:80", app.addr())
			c, br := dialProxy(t, tr)
			if code, body, _, err := rawGet(c, br, "http://app.test/1", "app.test"); err != nil || code != 200 || body != "app" {
				t.Fatalf("first request: %d %q %v", code, body, err)
			}
			if viaSetter {
				if err := tr.SetUpstreamProxy(ep.url()); err != nil {
					t.Fatal(err)
				}
			} else {
				storeRoute(t, tr, ep.url())
			}
			code, body, hdr, err := rawGet(c, br, "http://app.test/2", "app.test")
			switch {
			case viaSetter && err == nil:
				t.Fatalf("second request on the retired connection answered: %d %q", code, body)
			case !viaSetter && (err != nil || code != 403 || hdr.Get("X-Artex-Platform-Code") != intercept.TargetGateUnavailable):
				t.Fatalf("second request on the old route: %d %q %v %v", code, body, hdr, err)
			}
			if n := app.hits.Load(); n != 1 {
				t.Fatalf("the target got %d requests, want only the first", n)
			}
			if n := ep.tunnels.Load(); n != 0 {
				t.Fatalf("the old connection's request went to the egress proxy (%d tunnels)", n)
			}
			// A new connection: decided for the egress proxy, dialled by it.
			c2, br2 := dialProxy(t, tr)
			if code, body, _, err := rawGet(c2, br2, "http://app.test/3", "app.test"); err != nil || code != 200 || body != "app" {
				t.Fatalf("new connection: %d %q %v", code, body, err)
			}
			if n := ep.tunnels.Load(); n != 1 {
				t.Fatalf("egress proxy tunnels %d, want 1", n)
			}
			if v := g.vias(); len(v) < 2 || v[0] || !v[len(v)-1] {
				t.Fatalf("decisions (via the egress proxy): %v, want first direct, last via", v)
			}
			if _, dials := g.snapshot(); len(dials) != 1 {
				t.Fatalf("admission dials %v, want only the first request's", dials)
			}
			app.mu.Lock()
			conns := len(app.conns)
			app.mu.Unlock()
			if conns != 2 {
				t.Fatalf("the target saw %d connections, want 2 (direct, then through the egress proxy)", conns)
			}
		})
	}
}

// Setting the same egress proxy again keeps the route and its connections.
func TestSetUpstreamProxySameValueKeepsRoute(t *testing.T) {
	tr := &Traffic{}
	if err := tr.SetUpstreamProxy("http://10.0.0.1:3128"); err != nil {
		t.Fatal(err)
	}
	gen := tr.currentRoute().gen
	if err := tr.SetUpstreamProxy("http://10.0.0.1:3128"); err != nil {
		t.Fatal(err)
	}
	if tr.currentRoute().gen != gen {
		t.Fatalf("same value: generation %d -> %d", gen, tr.currentRoute().gen)
	}
	if err := tr.SetUpstreamProxy(""); err != nil {
		t.Fatal(err)
	}
	if r := tr.currentRoute(); r.gen != gen+1 || r.proxy != nil {
		t.Fatalf("cleared: %+v", r)
	}
}
