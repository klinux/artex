package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egressfw"
	"github.com/Autumn-27/artex/execid"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

type tableResolver map[string]string

func (r tableResolver) Name() string { return "table" }
func (r tableResolver) LookupIPs(_ context.Context, host string) ([]netip.Addr, error) {
	if ip, ok := r[host]; ok {
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func gateCode(t *testing.T, name string, err error, want string) {
	t.Helper()
	code, ok := intercept.IsTargetBlocked(err)
	if err == nil || !ok || (want != "" && code != want) {
		t.Fatalf("%s: %v (code %q), want refusal %s", name, err, code, want)
	}
}

// The server's gate (enforcing mode, installed directly: `on` is still
// refused at start-up): every owner that is not an attributed live task is
// refused; a task gets its scope's gate, without derived exemptions (D7),
// with recon sources for their exact host and port (D6), and the dial goes to
// the approved addresses.
func TestTaskGateEnforcing(t *testing.T) {
	m := isolationTestManager(t)
	ic := intercept.New(m.pg)
	ic.SetResolver(tableResolver{"llm.example": "198.51.100.5", "crt.sh": "198.51.100.20", "app.example": "203.0.113.7"})
	ic.SetDerivedExemptions(func() []string { return []string{"https://llm.example:443"} })
	var mu sync.Mutex
	var dialled []string
	ic.SetBaseDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialled = append(dialled, addr)
		mu.Unlock()
		a, b := net.Pipe()
		go b.Close()
		return a, nil
	})
	task, err := m.CreateTask("gate", "gate", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	live := db.TargetScopeRef{TaskID: tid}
	g := &taskGate{ic: ic, scope: func(s db.TargetScopeRef) (intercept.TargetScope, bool) {
		if s != live {
			return intercept.TargetScope{}, false
		}
		return intercept.TargetScope{TaskID: task.ID, Enabled: func() bool { return true }, Interceptor: ic}, true
	}}
	ctx := context.Background()
	for _, a := range []traffic.Attribution{
		{Class: traffic.OwnerUnknown, Reason: "sock_diag failed"},
		{Class: traffic.OwnerUnattributed, UID: 20999, Reason: "released"},
		{Class: traffic.OwnerUntasked, UID: DefaultExecUID},
		{Class: traffic.OwnerTask, UID: 20001}, // no scope
	} {
		_, err := g.Admit(ctx, traffic.ConnConnect, a, "app.example:443", false)
		gateCode(t, string(a.Class), err, intercept.TargetGateUnavailable)
	}
	_, err = g.Admit(ctx, traffic.ConnHTTP, traffic.Attribution{Class: traffic.OwnerTask, UID: 20001, Scope: db.TargetScopeRef{ConversationID: tid}}, "app.example:80", false)
	gateCode(t, "conversation with the task's number", err, intercept.TargetGateUnavailable)

	attr := traffic.Attribution{Class: traffic.OwnerTask, UID: 20001, Scope: live}
	_, err = g.Admit(ctx, traffic.ConnConnect, attr, "llm.example:443", false)
	gateCode(t, "derived exemption (D7)", err, intercept.TargetApprovalPending)

	clearRecon := func() {
		list, _ := m.pg.ListReconSources()
		for _, r := range list {
			_, _ = m.pg.RemoveReconSource(r.ID, "test")
		}
	}
	clearRecon()
	defer clearRecon()
	src, err := m.pg.AddReconSource("crt.sh", 443, "", "operator")
	if err != nil {
		t.Fatal(err)
	}
	a, err := g.Admit(ctx, traffic.ConnSOCKSTCP, attr, "crt.sh:443", false)
	if err != nil {
		t.Fatalf("recon source: %v", err)
	}
	// The admission reports what admitted it, for the connection registry.
	if b := a.By; b.Cover != "recon" || b.ReconID != src.ID || b.Host != "crt.sh" || b.Port != 443 || len(b.Addrs) != 1 || b.Addrs[0] != "198.51.100.20" {
		t.Fatalf("admitted by %+v", b)
	}
	c, err := a.Dial(ctx, "tcp")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	_, err = g.Admit(ctx, traffic.ConnSOCKSTCP, attr, "crt.sh:80", false)
	gateCode(t, "recon source, other port", err, intercept.TargetApprovalPending)
	mu.Lock()
	defer mu.Unlock()
	if len(dialled) != 1 || dialled[0] != "198.51.100.20:443" {
		t.Fatalf("dialled %v, want the approved address only", dialled)
	}
}

// D8: with per-task isolation (audit or on, per-task layout) agents get the
// local recording proxy also with capture off, and the proxy only forwards
// then; without isolation the capture-off address is the global proxy.
func TestAgentsAlwaysGetLocalProxyUnderIsolation(t *testing.T) {
	dir := t.TempDir()
	tr, err := traffic.Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	m := &Manager{traffic: tr, globalProxy: "http://global.example:3128"}
	m.SetTaskIsolation(TaskIsolation{Mode: execid.ModeOff, Layout: execid.LayoutShared})
	if got := m.ProxyAddr(); got != "http://global.example:3128" {
		t.Fatalf("off, capture off: %q", got)
	}
	for _, mode := range []execid.Mode{execid.ModeAudit, execid.ModeOn} {
		m.SetTaskIsolation(TaskIsolation{Mode: mode, Layout: execid.LayoutPerTask})
		m.identities.layout = &taskLayout{}
		if got := m.ProxyAddr(); got != tr.ProxyAddr() || got == "" {
			t.Fatalf("%s, capture off: %q, want the local proxy %q", mode, got, tr.ProxyAddr())
		}
		if ca := m.ProxyCACert(); ca != "" {
			t.Fatalf("%s, capture off: CA %q handed out for a forward-only proxy", mode, ca)
		}
		m.trafficOn = true
		if got := m.ProxyAddr(); got != tr.ProxyAddr() {
			t.Fatalf("%s, capture on: %q", mode, got)
		}
		m.trafficOn = false
	}
	if !strings.HasPrefix(tr.ProxyAddr(), "http://") {
		t.Fatalf("proxy addr %q", tr.ProxyAddr())
	}
}

// End to end in enforcing mode, with the kernel's attribution: the test
// process's own uid is neither root nor a task uid, so the recording proxy
// refuses its requests (unattributed, fail closed) with 403 and the platform
// code, before anything is dialled.
func TestStartTrafficAttributionOnGatesUnattributed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the client is the server, which is not gated")
	}
	if err := egressfw.ProbeSocketOwner(); err != nil {
		t.Skip("sock_diag unavailable:", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()
	m := &Manager{traffic: tr, interceptor: intercept.New(nil)}
	m.SetTaskIsolation(TaskIsolation{Mode: execid.ModeOn, Layout: execid.LayoutPerTask, Range: execid.UIDRange{Low: 20000, High: 29999}})
	m.identities.layout = &taskLayout{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	StartTrafficAttribution(ctx, m, testExecPriv)
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	u, _ := url.Parse(tr.ProxyAddr())
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}, Timeout: 5 * time.Second}
	var resp *http.Response
	for i := 0; i < 50; i++ {
		if resp, err = c.Get(srv.URL); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 || resp.Header.Get("X-Artex-Platform-Code") != intercept.TargetGateUnavailable || hits.Load() != 0 {
		t.Fatalf("status %d code %q hits %d", resp.StatusCode, resp.Header.Get("X-Artex-Platform-Code"), hits.Load())
	}
}

// fixedAttributor attributes every connection to one scope.
type fixedAttributor struct{ attr traffic.Attribution }

func (f fixedAttributor) Attribute(netip.AddrPort, netip.AddrPort) traffic.Attribution { return f.attr }
func (fixedAttributor) Observe(traffic.ConnEvent)                                      {}

// changingResolver answers first, then second, counting lookups.
type changingResolver struct {
	first, second string
	n             atomic.Int32
}

func (r *changingResolver) Name() string { return "changing" }
func (r *changingResolver) LookupIPs(context.Context, string) ([]netip.Addr, error) {
	if r.n.Add(1) == 1 {
		return []netip.Addr{netip.MustParseAddr(r.first)}, nil
	}
	return []netip.Addr{netip.MustParseAddr(r.second)}, nil
}

// Invariant: no second resolution between the gate decision and the dial
// through the recording proxy's dial hook. The resolver answers a metadata
// address on every lookup after the first; the request still reaches the
// approved address, and the name was resolved once.
func TestProxyGateNoSecondLookup(t *testing.T) {
	m := isolationTestManager(t)
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	ic := intercept.New(m.pg)
	res := &changingResolver{first: "203.0.113.7", second: "169.254.169.254"}
	ic.SetResolver(res)
	var mu sync.Mutex
	var dialled []string
	ic.SetBaseDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialled = append(dialled, addr)
		mu.Unlock()
		if addr != "203.0.113.7:"+port {
			return nil, &net.OpError{Op: "dial", Err: net.UnknownNetworkError("unexpected address " + addr)}
		}
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	})
	clearRecon := func() {
		list, _ := m.pg.ListReconSources()
		for _, r := range list {
			_, _ = m.pg.RemoveReconSource(r.ID, "test")
		}
	}
	clearRecon()
	defer clearRecon()
	if _, err := m.pg.AddReconSource("app.example", p, "", "operator"); err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	tr, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()
	scope := db.TargetScopeRef{TaskID: 424242}
	tr.SetAttributor(fixedAttributor{traffic.Attribution{Class: traffic.OwnerTask, UID: 20001, Scope: scope}})
	tr.SetGate(&taskGate{ic: ic, scope: func(s db.TargetScopeRef) (intercept.TargetScope, bool) {
		return intercept.TargetScope{TaskID: "424242", Enabled: func() bool { return true }, Interceptor: ic}, s == scope
	}})
	u, _ := url.Parse(tr.ProxyAddr())
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}, Timeout: 5 * time.Second}
	var resp *http.Response
	for i := 0; i < 50; i++ {
		if resp, err = c.Get("http://app.example:" + port + "/"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if resp.StatusCode != 200 || hits.Load() != 1 || len(dialled) != 1 || dialled[0] != "203.0.113.7:"+port || res.n.Load() != 1 {
		t.Fatalf("status %d hits %d dialled %v lookups %d", resp.StatusCode, hits.Load(), dialled, res.n.Load())
	}
}
