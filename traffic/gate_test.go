package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
)

// Enforcing-mode tests of the listeners (gate.go, design 5.7 P2b): a fake
// Gate with the server's policy shape (only attributed tasks pass, each
// destination must be allowed) whose admissions dial a local server.

type fakeGate struct {
	mu    sync.Mutex
	allow map[string]string // normalised dest -> address actually dialled
	calls []string          // "kind scope dest"
	dials []string          // "scope dest -> addr"
}

func newFakeGate() *fakeGate { return &fakeGate{allow: map[string]string{}} }

func (g *fakeGate) permit(dest, to string) {
	g.mu.Lock()
	g.allow[dest] = to
	g.mu.Unlock()
}

func scopeKey(a Attribution) string {
	if a.Scope.TaskID > 0 {
		return "task " + strconv.FormatInt(a.Scope.TaskID, 10)
	}
	if a.Scope.ConversationID > 0 {
		return "conversation " + strconv.FormatInt(a.Scope.ConversationID, 10)
	}
	return string(a.Class)
}

func (g *fakeGate) Admit(_ context.Context, kind string, attr Attribution, dest string, _ bool) (Admission, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls = append(g.calls, kind+" "+scopeKey(attr)+" "+dest)
	if !attr.Attributed() {
		return Admission{}, intercept.NewTargetRefusal(intercept.TargetGateUnavailable, dest, "the owner "+string(attr.Class)+" is not an attributed task")
	}
	to, ok := g.allow[dest]
	if !ok {
		return Admission{}, intercept.NewTargetRefusal(intercept.TargetApprovalPending, dest, dest+" is not approved")
	}
	sk := scopeKey(attr)
	return Admission{
		Dest: dest,
		Dial: func(ctx context.Context, network string) (net.Conn, error) {
			g.mu.Lock()
			g.dials = append(g.dials, sk+" "+dest+" -> "+to)
			g.mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, to)
		},
		UDP4: func() (*net.UDPAddr, error) { return net.ResolveUDPAddr("udp4", to) },
	}, nil
}

func (g *fakeGate) snapshot() (calls, dials []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.calls...), append([]string(nil), g.dials...)
}

func convAttr(id int64) Attribution {
	return Attribution{Class: OwnerTask, UID: 20002, Scope: db.TargetScopeRef{ConversationID: id}}
}

// gatedProxy is a recording proxy with a fake attributor and the fake gate.
func gatedProxy(t *testing.T, attr Attribution) (*Traffic, *fakeAttributor, *fakeGate) {
	t.Helper()
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	tr, _, _ := startProxy(t)
	fa := &fakeAttributor{attr: attr, byPort: map[uint16]Attribution{}}
	tr.SetAttributor(fa)
	g := newFakeGate()
	tr.SetGate(g)
	return tr, fa, g
}

// countingServer counts HTTP requests and records each request's connection.
type countingServer struct {
	*httptest.Server
	hits  atomic.Int64
	mu    sync.Mutex
	conns map[string]map[string]bool // RemoteAddr -> X-Scope values
}

func newCountingServer(t *testing.T, body string, useTLS bool) *countingServer {
	t.Helper()
	cs := &countingServer{conns: map[string]map[string]bool{}}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs.hits.Add(1)
		cs.mu.Lock()
		if cs.conns[r.RemoteAddr] == nil {
			cs.conns[r.RemoteAddr] = map[string]bool{}
		}
		cs.conns[r.RemoteAddr][r.Header.Get("X-Scope")] = true
		cs.mu.Unlock()
		_, _ = io.WriteString(w, body)
	})
	if useTLS {
		cs.Server = httptest.NewTLSServer(h)
	} else {
		cs.Server = httptest.NewServer(h)
	}
	t.Cleanup(cs.Close)
	return cs
}

func (cs *countingServer) addr() string { return cs.Listener.Addr().String() }

func doGet(c *http.Client, u string, hdr map[string]string) (int, string, http.Header, error) {
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header, nil
}

// Plain HTTP: an approved destination is fetched through the admission's
// dial; another is refused with 403 and the platform code, and never
// reaches anything.
func TestGateMITMPlainHTTP(t *testing.T) {
	tr, _, g := gatedProxy(t, taskAttr(7))
	app := newCountingServer(t, "app", false)
	g.permit("app.test:80", app.addr())
	c := proxyClient(t, tr, tr.ProxyAddr())
	if code, body, _, err := doGet(c, "http://app.test/x", nil); err != nil || code != 200 || body != "app" {
		t.Fatalf("approved: %d %q %v", code, body, err)
	}
	code, body, hdr, err := doGet(c, "http://evil.test/x", nil)
	if err != nil || code != 403 || hdr.Get("X-Artex-Platform-Code") != intercept.TargetApprovalPending || !strings.Contains(body, "evil.test") {
		t.Fatalf("refused: %d %q %v %v", code, body, hdr, err)
	}
	if app.hits.Load() != 1 {
		t.Fatalf("upstream hits %d", app.hits.Load())
	}
	_, dials := g.snapshot()
	if len(dials) != 1 || dials[0] != "task 7 app.test:80 -> "+app.addr() {
		t.Fatalf("dials %v", dials)
	}
}

// CONNECT, intercepted: the tunnel's upstream is the admission's; a refused
// CONNECT is answered 403 and nothing is dialled.
func TestGateMITMConnectIntercepted(t *testing.T) {
	tr, _, g := gatedProxy(t, taskAttr(7))
	app := newCountingServer(t, "tls-app", true)
	g.permit("app.test:443", app.addr())
	c := proxyClient(t, tr, tr.ProxyAddr())
	if code, body, _, err := doGet(c, "https://app.test/", nil); err != nil || code != 200 || body != "tls-app" {
		t.Fatalf("approved: %d %q %v", code, body, err)
	}
	_, _, _, err := doGet(c, "https://evil.test/", nil)
	if err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("refused CONNECT: %v", err)
	}
	// One decision per CONNECT: the dial hook used the CONNECT's admission
	// instead of deciding (and resolving) again.
	if calls, dials := g.snapshot(); len(dials) != 1 || len(calls) != 2 {
		t.Fatalf("calls %v dials %v", calls, dials)
	}
}

// CONNECT, passthrough (a host the proxy does not intercept): the same.
func TestGateMITMConnectPassthrough(t *testing.T) {
	tr, _, g := gatedProxy(t, taskAttr(7))
	app := newCountingServer(t, "passthrough", true)
	g.permit("app.test:443", app.addr())
	until := time.Now().Add(time.Hour)
	tr.pass.Store("app.test", until)
	tr.pass.Store("evil.test", until)
	u, _ := url.Parse(tr.ProxyAddr())
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if code, body, _, err := doGet(c, "https://app.test/", nil); err != nil || code != 200 || body != "passthrough" {
		t.Fatalf("approved: %d %q %v", code, body, err)
	}
	if _, _, _, err := doGet(c, "https://evil.test/", nil); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("refused passthrough: %v", err)
	}
	_, dials := g.snapshot()
	if len(dials) != 1 || !strings.HasPrefix(dials[0], "task 7 app.test:443") {
		t.Fatalf("dials %v", dials)
	}
}

// Invariant: an approved CONNECT cannot be retargeted from inside the
// intercepted tunnel by its Host header, an absolute URI or the TLS SNI.
func TestGateMITMTunnelRetargetRefused(t *testing.T) {
	tr, _, g := gatedProxy(t, taskAttr(7))
	app := newCountingServer(t, "tls-app", true)
	g.permit("app.test:443", app.addr())
	g.permit("evil.test:443", app.addr()) // even an approved other host: not through this tunnel
	proxyAddr := tr.addr

	try := func(sni, requestLine, host string) (status string, err error) {
		c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
		if err != nil {
			return "", err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "CONNECT app.test:443 HTTP/1.1\r\nHost: app.test:443\r\n\r\n")
		br := bufio.NewReader(c)
		line, err := br.ReadString('\n')
		if err != nil || !strings.Contains(line, "200") {
			return line, fmt.Errorf("CONNECT: %q %v", line, err)
		}
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				return "", err
			}
			if l == "\r\n" {
				break
			}
		}
		tc := tls.Client(c, &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err := tc.Handshake(); err != nil {
			return "", err
		}
		fmt.Fprintf(tc, "%s\r\nHost: %s\r\nConnection: close\r\n\r\n", requestLine, host)
		resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.Status, nil
	}
	if st, err := try("app.test", "GET / HTTP/1.1", "app.test"); err != nil || !strings.HasPrefix(st, "200") {
		t.Fatalf("control: %q %v", st, err)
	}
	before := app.hits.Load()
	for _, c := range []struct{ name, sni, line, host string }{
		{"Host header", "app.test", "GET / HTTP/1.1", "evil.test"},
		{"Host header, other port", "app.test", "GET / HTTP/1.1", "app.test:8443"},
		{"absolute URI", "app.test", "GET https://evil.test/ HTTP/1.1", "app.test"},
		{"SNI", "evil.test", "GET / HTTP/1.1", "app.test"},
	} {
		st, err := try(c.sni, c.line, c.host)
		t.Logf("%s: status %q err %v", c.name, st, err)
		if err == nil && !strings.HasPrefix(st, "403") {
			t.Errorf("%s: %q, want 403 or a closed tunnel", c.name, st)
		}
	}
	if got := app.hits.Load(); got != before {
		t.Fatalf("%d retargeted requests reached the upstream", got-before)
	}
}

// Invariant: upstream connections are never shared between scopes, also
// for a task and a conversation of the same number, and a plain-HTTP
// connection that switches host gets its own upstream connection.
func TestGateMITMPoolIsolationTaskVsConversation(t *testing.T) {
	tr, fa, g := gatedProxy(t, Attribution{Class: OwnerUnknown})
	app := newCountingServer(t, "app", false)
	other := newCountingServer(t, "other", false)
	g.permit("app.test:80", app.addr())
	g.permit("other.test:80", other.addr())
	u, _ := url.Parse(tr.ProxyAddr())
	client := func(attr Attribution) *http.Client {
		return &http.Client{Transport: &http.Transport{
			Proxy: http.ProxyURL(u),
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				if err == nil {
					fa.mu.Lock()
					fa.byPort[uint16(c.LocalAddr().(*net.TCPAddr).Port)] = attr
					fa.mu.Unlock()
				}
				return c, err
			},
			MaxConnsPerHost: 1, // one proxy connection per client: requests share it
		}}
	}
	ca, cb := client(taskAttr(7)), client(convAttr(7))
	for i := range 3 {
		for _, c := range []struct {
			cl    *http.Client
			scope string
		}{{ca, "task 7"}, {cb, "conversation 7"}} {
			for _, h := range []struct{ u, want string }{{"http://app.test/", "app"}, {"http://other.test/", "other"}} {
				code, body, _, err := doGet(c.cl, h.u, map[string]string{"X-Scope": c.scope})
				if err != nil || code != 200 || body != h.want {
					t.Fatalf("round %d %s %s: %d %q %v", i, c.scope, h.u, code, body, err)
				}
			}
		}
	}
	for _, cs := range []*countingServer{app, other} {
		cs.mu.Lock()
		for remote, scopes := range cs.conns {
			if len(scopes) != 1 {
				t.Errorf("upstream connection %s served %v", remote, scopes)
			}
		}
		cs.mu.Unlock()
	}
	_, dials := g.snapshot()
	t.Logf("dials %v", dials)
	if len(dials) < 4 {
		t.Fatalf("dials %v: want at least one per scope and host", dials)
	}
	for _, d := range dials {
		dest := strings.Fields(d)[2]
		if strings.HasPrefix(d, "task 7 ") == strings.HasPrefix(d, "conversation 7 ") {
			t.Errorf("dial %q", d)
		}
		if (dest == "app.test:80") != strings.HasSuffix(d, app.addr()) {
			t.Errorf("dial %q went to the wrong server", d)
		}
	}
}

// An owner that is not an attributed task is refused on every path, and a
// gate without an attributor refuses everything; the server's own
// connections are not gated.
func TestGateMITMUnattributedAndServer(t *testing.T) {
	for _, attr := range []Attribution{
		{Class: OwnerUnknown, Reason: "lookup failed"},
		{Class: OwnerUnattributed, UID: 20999, Reason: "released"},
		{Class: OwnerUntasked, UID: 10001},
	} {
		tr, _, g := gatedProxy(t, attr)
		app := newCountingServer(t, "app", false)
		g.permit("app.test:80", app.addr())
		c := proxyClient(t, tr, tr.ProxyAddr())
		code, _, hdr, err := doGet(c, "http://app.test/", nil)
		if err != nil || code != 403 || hdr.Get("X-Artex-Platform-Code") != intercept.TargetGateUnavailable || app.hits.Load() != 0 {
			t.Fatalf("%s: %d %v %v hits %d", attr.Class, code, hdr, err, app.hits.Load())
		}
	}
	// The server (uid 0): not decided by the gate, dialled as before.
	tr, _, g := gatedProxy(t, Attribution{Class: OwnerServer})
	app := newCountingServer(t, "server", false)
	c := proxyClient(t, tr, tr.ProxyAddr())
	if code, body, _, err := doGet(c, app.URL+"/", nil); err != nil || code != 200 || body != "server" {
		t.Fatalf("server: %d %q %v", code, body, err)
	}
	if calls, _ := g.snapshot(); len(calls) != 0 {
		t.Fatalf("the gate decided the server's connection: %v", calls)
	}
	// A gate without an attributor.
	tr.SetAttributor(nil)
	c2 := proxyClient(t, tr, tr.ProxyAddr())
	c2.Transport.(*http.Transport).DisableKeepAlives = true
	if code, _, _, err := doGet(c2, app.URL+"/", nil); err != nil || code != 403 {
		t.Fatalf("no attributor: %d %v", code, err)
	}
}

// SOCKS5 CONNECT is decided for the owner and dialled by the admission,
// never by the listener's own dialer.
func TestGateSOCKS5TCP(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	ln, _ := startEchoServer(t, "tcp", "127.0.0.1:0")
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	fa := &fakeAttributor{attr: taskAttr(7)}
	tr.SetAttributor(fa)
	g := newFakeGate()
	g.permit("app.test:7", ln.Addr().String())
	tr.SetGate(g)
	var listenerDials atomic.Int32
	proxyAddr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0", DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
		listenerDials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, n, a)
	}})
	if err != nil {
		t.Fatal(err)
	}
	c, rep := socks5DialNoAuth(t, proxyAddr, "app.test", 7)
	if rep != socks5RepSuccess {
		t.Fatalf("approved: rep 0x%02x", rep)
	}
	_, _ = c.Write([]byte("hi"))
	_ = c.(*net.TCPConn).CloseWrite()
	if b, _ := io.ReadAll(c); string(b) != "hi" {
		t.Fatalf("echo %q", b)
	}
	c.Close()
	if _, rep := socks5DialNoAuth(t, proxyAddr, "evil.test", 7); rep != socks5RepNotAllowed {
		t.Fatalf("refused: rep 0x%02x", rep)
	}
	fa.mu.Lock()
	fa.attr = Attribution{Class: OwnerUnattributed, UID: 20999}
	fa.mu.Unlock()
	if _, rep := socks5DialNoAuth(t, proxyAddr, "app.test", 7); rep != socks5RepNotAllowed {
		t.Fatalf("unattributed: rep 0x%02x", rep)
	}
	if listenerDials.Load() != 0 {
		t.Fatalf("the listener's own dialer was used %d times", listenerDials.Load())
	}
}

// The transparent listener: the same.
func TestGateTransparent(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	ln, _ := startEchoServer(t, "tcp4", "127.0.0.1:0")
	echo := ln.Addr().(*net.TCPAddr)
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	fa := &fakeAttributor{attr: taskAttr(9)}
	tr.SetAttributor(fa)
	g := newFakeGate()
	tr.SetGate(g)
	addr, err := tr.StartTransparentTCP(TransparentTCPConfig{Addr: "127.0.0.1:0",
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			t.Error("listener dialer used")
			return nil, io.EOF
		},
		origDst: func(net.Conn) (net.IP, int, error) { return echo.IP.To4(), echo.Port, nil }})
	if err != nil {
		t.Fatal(err)
	}
	roundTrip := func() string {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Write([]byte("x"))
		_ = c.(*net.TCPConn).CloseWrite()
		b, _ := io.ReadAll(c)
		return string(b)
	}
	if got := roundTrip(); got != "" {
		t.Fatalf("unapproved: %q", got)
	}
	g.permit(echo.String(), echo.String())
	if got := roundTrip(); got != "x" {
		t.Fatalf("approved: %q", got)
	}
	calls, _ := g.snapshot()
	if len(calls) != 2 || calls[0] != "transparent task 9 "+echo.String() {
		t.Fatalf("calls %v", calls)
	}
}
