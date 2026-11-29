package traffic

import (
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/egress"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// A request whose destination is replaced after the gate's decision (an
// addon rewrote its URL host in the Request phase; the rewrite rules and the
// tamper hooks cannot: rewrite_hooks_test.go "host_change") is decided again
// for the host it is sent to, by the dial hook or, through the egress proxy,
// by the upstream proxy lookup, and refused when that host is not approved.
// Nothing reaches the rewritten host. Pins the behaviour of 0423ced.

// hostRewriter replaces the URL host of every request in the Request phase
// (after Requestheaders, where the gate decided the original host).
type hostRewriter struct {
	mproxy.BaseAddon
	mu   sync.Mutex
	host string // "" leaves requests alone
}

func (a *hostRewriter) Request(f *mproxy.Flow) {
	a.mu.Lock()
	h := a.host
	a.mu.Unlock()
	if h != "" && f.Request != nil && f.Request.URL != nil {
		u := *f.Request.URL
		u.Host = h
		f.Request.URL = &u
	}
}

func (a *hostRewriter) set(h string) {
	a.mu.Lock()
	a.host = h
	a.mu.Unlock()
}

func rewriteProxy(t *testing.T) (*Traffic, *viaGate, *hostRewriter) {
	t.Helper()
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	rw := &hostRewriter{}
	tr, _, _ := startProxy(t, rw)
	tr.SetAttributor(&fakeAttributor{attr: taskAttr(7), byPort: map[uint16]Attribution{}})
	g := &viaGate{fakeGate: newFakeGate()}
	tr.SetGate(g)
	return tr, g, rw
}

func TestGateRewrittenHostDecidedByGate(t *testing.T) {
	t.Run("plain HTTP, out of scope", func(t *testing.T) {
		tr, g, rw := rewriteProxy(t)
		app := newCountingServer(t, "app", false)
		evil := newCountingServer(t, "evil", false)
		g.permit("app.test:80", app.addr())
		rw.set(evil.addr())
		c := proxyClient(t, tr, tr.ProxyAddr())
		code, body, _, err := doGet(c, "http://app.test/x", nil)
		if err == nil && code == 200 {
			t.Fatalf("the rewritten request went through: %d %q", code, body)
		}
		calls, dials := g.snapshot()
		if !hasCall(calls, "http task 7 "+evil.addr()) {
			t.Errorf("the rewritten host was not decided by the gate: %v", calls)
		}
		if len(dials) != 0 || evil.hits.Load() != 0 || app.hits.Load() != 0 {
			t.Errorf("dials %v, evil hits %d, app hits %d", dials, evil.hits.Load(), app.hits.Load())
		}
	})
	t.Run("plain HTTP keep-alive, second request rewritten", func(t *testing.T) {
		tr, g, rw := rewriteProxy(t)
		app := newCountingServer(t, "app", false)
		evil := newCountingServer(t, "evil", false)
		g.permit("app.test:80", app.addr())
		c, br := dialProxy(t, tr)
		if code, body, _, err := rawGet(c, br, "http://app.test/1", "app.test"); err != nil || code != 200 || body != "app" {
			t.Fatalf("first request: %d %q %v", code, body, err)
		}
		rw.set(evil.addr())
		if code, body, _, err := rawGet(c, br, "http://app.test/2", "app.test"); err == nil && code == 200 {
			t.Fatalf("the rewritten request went through: %d %q", code, body)
		}
		calls, _ := g.snapshot()
		if !hasCall(calls, "http task 7 "+evil.addr()) {
			t.Errorf("the rewritten host was not decided by the gate: %v", calls)
		}
		if evil.hits.Load() != 0 || app.hits.Load() != 1 {
			t.Errorf("evil hits %d, app hits %d", evil.hits.Load(), app.hits.Load())
		}
	})
	t.Run("plain HTTP, approved rewritten host", func(t *testing.T) {
		tr, g, rw := rewriteProxy(t)
		app := newCountingServer(t, "app", false)
		other := newCountingServer(t, "other", false)
		g.permit("app.test:80", app.addr())
		g.permit("other.test:80", other.addr())
		rw.set("other.test")
		c := proxyClient(t, tr, tr.ProxyAddr())
		if code, body, _, err := doGet(c, "http://app.test/x", nil); err != nil || code != 200 || body != "other" {
			t.Fatalf("approved rewrite: %d %q %v", code, body, err)
		}
		calls, dials := g.snapshot()
		if !hasCall(calls, "http task 7 other.test:80") || len(dials) != 1 || !strings.HasPrefix(dials[0], "task 7 other.test:80 -> ") {
			t.Errorf("calls %v dials %v", calls, dials)
		}
		if app.hits.Load() != 0 {
			t.Errorf("app hits %d", app.hits.Load())
		}
	})
	t.Run("intercepted tunnel, out of scope", func(t *testing.T) {
		tr, g, rw := rewriteProxy(t)
		app := newCountingServer(t, "tls-app", true)
		evil := newCountingServer(t, "tls-evil", true)
		g.permit("app.test:443", app.addr())
		rw.set(evil.addr())
		c := proxyClient(t, tr, tr.ProxyAddr())
		code, body, _, err := doGet(c, "https://app.test/x", nil)
		if err == nil && code == 200 {
			t.Fatalf("the rewritten request went through: %d %q", code, body)
		}
		calls, _ := g.snapshot()
		if !hasCall(calls, "connect task 7 "+evil.addr()) {
			t.Errorf("the rewritten host was not decided by the gate: %v", calls)
		}
		if evil.hits.Load() != 0 || app.hits.Load() != 0 {
			t.Errorf("evil hits %d, app hits %d", evil.hits.Load(), app.hits.Load())
		}
	})
	t.Run("through the egress proxy, out of scope", func(t *testing.T) {
		tr, g, rw := rewriteProxy(t)
		app := newCountingServer(t, "app", false)
		evil := newCountingServer(t, "evil", false)
		ep := newFakeEgressProxy(t, evil.addr())
		if err := tr.SetUpstreamProxy(ep.url()); err != nil {
			t.Fatal(err)
		}
		g.permit("app.test:80", app.addr())
		rw.set(evil.addr())
		c := proxyClient(t, tr, tr.ProxyAddr())
		code, body, _, err := doGet(c, "http://app.test/x", nil)
		if err == nil && code == 200 {
			t.Fatalf("the rewritten request went through: %d %q", code, body)
		}
		calls, _ := g.snapshot()
		if !hasCall(calls, "http task 7 "+evil.addr()) {
			t.Errorf("the rewritten host was not decided by the gate: %v", calls)
		}
		if v := g.vias(); len(v) != 2 || !v[1] {
			t.Errorf("decisions (via the egress proxy): %v", v)
		}
		if ep.tunnels.Load() != 0 || evil.hits.Load() != 0 || app.hits.Load() != 0 {
			t.Errorf("tunnels %d, evil hits %d, app hits %d", ep.tunnels.Load(), evil.hits.Load(), app.hits.Load())
		}
	})
}

func hasCall(calls []string, want string) bool {
	for _, c := range calls {
		if c == want {
			return true
		}
	}
	return false
}
