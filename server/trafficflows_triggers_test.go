package server

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic"
)

// The fine-grained triggers of design 5.7.1 (P2c-2), end to end: the real
// API changes the policy, the server's task gate decides, the recording
// proxy and SOCKS5 carry the flows. Each trigger closes the active flows it
// covers and refuses the admissions it covers that have not dialled yet (a
// plain-HTTP request whose body is still trickling in), and leaves every
// other flow working.

// triggerRig is a gated recording proxy and SOCKS5 listener in front of one
// HTTP backend; every upstream connection the interceptor opens goes to it.
type triggerRig struct {
	*gateServer
	tr        *traffic.Traffic
	pa        *rigAttributor
	socksAddr string
	proxyHost string
	dials     atomic.Int64
	hits      atomic.Int64
	a, b      db.TargetScopeRef
	res       *rigResolver
}

// rigAttributor attributes a client connection by its source port, which
// the test registers right after connecting: a listener that attributes at
// accept may ask first, so a missing port is waited for briefly.
type rigAttributor struct {
	mu     sync.Mutex
	byPort map[uint16]traffic.Attribution
}

func (a *rigAttributor) Attribute(peer, _ netip.AddrPort) traffic.Attribution {
	deadline := time.Now().Add(2 * time.Second)
	for {
		a.mu.Lock()
		at, ok := a.byPort[peer.Port()]
		a.mu.Unlock()
		if ok {
			return at
		}
		if time.Now().After(deadline) {
			return traffic.Attribution{Class: traffic.OwnerUnknown, Reason: "test"}
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (a *rigAttributor) Observe(traffic.ConnEvent) {}

// rigResolver is a table of names the test may change.
type rigResolver struct {
	mu sync.Mutex
	m  map[string]string
}

func (r *rigResolver) Name() string { return "rig" }
func (r *rigResolver) LookupIPs(_ context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ip, ok := r.m[host]; ok {
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (r *rigResolver) set(host, ip string) {
	r.mu.Lock()
	r.m[host] = ip
	r.mu.Unlock()
}

func newTriggerRig(t *testing.T) *triggerRig {
	t.Helper()
	g := newGateServer(t)
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	r := &triggerRig{gateServer: g, res: &rigResolver{m: map[string]string{
		"app.example.com":   "203.0.113.7",
		"other.example.com": "203.0.113.8",
		"pypi.example.org":  "151.101.0.223",
		"crt.example.net":   "198.51.100.20",
	}}}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.hits.Add(1)
		_, _ = io.Copy(io.Discard, req.Body)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(backend.Close)
	ic := g.m.interceptor
	ic.SetResolver(r.res)
	ic.SetBaseDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
		r.dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, backend.Listener.Addr().String())
	})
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
	go func() { _ = tr.Start() }()
	r.tr = tr
	r.pa = &rigAttributor{byPort: map[uint16]traffic.Attribution{}}
	tr.SetAttributor(r.pa)
	tr.SetGate(&taskGate{scope: g.m.scopeTarget, ic: ic})
	if r.socksAddr, err = tr.StartSOCKS5(traffic.SOCKS5Config{Addr: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(tr.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	r.proxyHost = u.Host
	g.m.mu.Lock()
	old := g.m.traffic
	g.m.traffic = tr
	g.m.mu.Unlock()
	t.Cleanup(func() {
		g.m.mu.Lock()
		g.m.traffic = old
		g.m.mu.Unlock()
		_ = tr.Close()
	})
	on := true
	r.a = taskRef(t, g.newTask(t, db.TaskCreateOptions{TargetGate: &on}))
	r.b = taskRef(t, g.newTask(t, db.TaskCreateOptions{TargetGate: &on}))
	// The proxy is up once a connection is accepted.
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", r.proxyHost)
		if err == nil {
			c.Close()
			break
		}
		if i > 50 {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return r
}

// pin approves host:443 for scope with ips, through a target request.
func (r *triggerRig) pin(t *testing.T, scope db.TargetScopeRef, host string, ips ...string) *db.TargetPin {
	t.Helper()
	p, ok, err := r.m.pg.ResolveTargetRequest(openTargetRow(t, r.m.pg, scope, host, ips...), true, "operator", "192.0.2.1")
	if err != nil || !ok || p == nil {
		t.Fatalf("pin %s: %+v %v %v", host, p, ok, err)
	}
	return p
}

// dialAs connects to addr with a client socket attributed to scope.
func (r *triggerRig) dialAs(t *testing.T, addr string, scope db.TargetScopeRef) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	r.pa.mu.Lock()
	r.pa.byPort[uint16(c.LocalAddr().(*net.TCPAddr).Port)] = traffic.Attribution{Class: traffic.OwnerTask, UID: 20001, Scope: scope}
	r.pa.mu.Unlock()
	return c
}

// rigFlow is an open SOCKS5 stream to the backend, by way of host:port.
type rigFlow struct {
	c  net.Conn
	br *bufio.Reader
}

// get sends one keep-alive request over the stream.
func (f rigFlow) get() bool {
	_ = f.c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(f.c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		return false
	}
	resp, err := http.ReadResponse(f.br, nil)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode == 200
}

// open opens a SOCKS5 CONNECT stream of scope to host:port and makes one
// request on it.
func (r *triggerRig) open(t *testing.T, scope db.TargetScopeRef, host string, port int) rigFlow {
	t.Helper()
	c := r.dialAs(t, r.socksAddr, scope)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	req := []byte{5, 1, 0, 5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2+10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[3] != 0 {
		t.Fatalf("socks %s:%d for %+v: reply %v %v", host, port, scope, reply, err)
	}
	f := rigFlow{c, bufio.NewReader(c)}
	if !f.get() {
		t.Fatalf("socks %s:%d for %+v: no answer", host, port, scope)
	}
	return f
}

// rigPending is a plain-HTTP request of the recording proxy that the gate
// admitted and that has not dialled yet: its body is still coming.
type rigPending struct {
	c  net.Conn
	br *bufio.Reader
}

// pending sends the headers and half the body of a POST to host:port, and
// waits for its admission.
func (r *triggerRig) pending(t *testing.T, scope db.TargetScopeRef, host string, port int) rigPending {
	t.Helper()
	dest := net.JoinHostPort(host, strconv.Itoa(port))
	before := r.flowsTo(scope, traffic.ConnHTTP, dest)
	c := r.dialAs(t, r.proxyHost, scope)
	fmt.Fprintf(c, "POST http://%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: 10\r\n\r\nhello", dest, dest)
	waitCond(t, "the admission of "+dest, func() bool { return r.flowsTo(scope, traffic.ConnHTTP, dest) > before })
	return rigPending{c, bufio.NewReader(c)}
}

// finish sends the rest of the body; it reports whether the request went
// through.
func (p rigPending) finish() bool {
	_ = p.c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(p.c, "world"); err != nil {
		return false
	}
	resp, err := http.ReadResponse(p.br, nil)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode == 200
}

func (r *triggerRig) flowsTo(scope db.TargetScopeRef, kind, dest string) int {
	n := 0
	for _, f := range r.tr.Flows(scope) {
		if f.Kind == kind && f.Dest == dest {
			n++
		}
	}
	return n
}

func waitCond(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// expect checks what a trigger did: each closed flow is closed, each
// refused pending admission dials nothing and fails, each kept flow and
// pending admission still works.
func (r *triggerRig) expect(t *testing.T, closed []rigFlow, refused []rigPending, kept []rigFlow, completes []rigPending) {
	t.Helper()
	for n, f := range closed {
		if !isClosed(f.c) {
			t.Fatalf("covered flow %d stayed open", n)
		}
	}
	dials := r.dials.Load()
	for n, p := range refused {
		if p.finish() {
			t.Fatalf("covered pending admission %d went through", n)
		}
	}
	if got := r.dials.Load(); got != dials {
		t.Fatalf("covered pending admissions dialled %d times", got-dials)
	}
	for n, f := range kept {
		if !f.get() {
			t.Fatalf("flow %d not covered by the trigger stopped working", n)
		}
	}
	for n, p := range completes {
		if !p.finish() {
			t.Fatalf("pending admission %d not covered by the trigger was refused", n)
		}
	}
}

// Pin revoked (operator, through the API): the flows of that scope admitted
// by that pin are closed, its pending admissions dial nothing; another pin's
// flows of the scope and the other scope's flows to the same host keep
// working.
func TestTriggerPinRevoked(t *testing.T) {
	r := newTriggerRig(t)
	pa := r.pin(t, r.a, "app.example.com", "203.0.113.7")
	r.pin(t, r.a, "other.example.com", "203.0.113.8")
	r.pin(t, r.b, "app.example.com", "203.0.113.7")

	active := r.open(t, r.a, "app.example.com", 443)
	pending := r.pending(t, r.a, "app.example.com", 443)
	otherPin := r.open(t, r.a, "other.example.com", 443)
	otherPinPending := r.pending(t, r.a, "other.example.com", 443)
	otherScope := r.open(t, r.b, "app.example.com", 443)
	otherScopePending := r.pending(t, r.b, "app.example.com", 443)

	code, out := r.do(t, "POST", fmt.Sprintf("/api/tasks/%d/target-pins/%d/revoke", r.a.TaskID, pa.ID), "")
	if code != 200 || out["status"] != db.TargetPinRevoked {
		t.Fatalf("revoke: %d %v", code, out)
	}
	r.expect(t, []rigFlow{active}, []rigPending{pending},
		[]rigFlow{otherPin, otherScope}, []rigPending{otherPinPending, otherScopePending})
	if r.flowsTo(r.a, traffic.ConnSOCKSTCP, "app.example.com:443") != 0 {
		t.Fatalf("flows of the revoked pin left: %v", r.tr.Flows(r.a))
	}
	// Revoking it again (no longer active) closes nothing new.
	if code, _ := r.do(t, "POST", fmt.Sprintf("/api/tasks/%d/target-pins/%d/revoke", r.a.TaskID, pa.ID), ""); code != 200 {
		t.Fatalf("revoke again: %d", code)
	}
	if !otherPin.get() {
		t.Fatal("a repeated revocation closed another pin's flow")
	}
}

// Pin superseded with other addresses: an approval that supersedes the
// active pin keeps every flow whose addresses the new version holds (today
// an approval only adds addresses: through the API nothing is closed); a
// version without an admitted address closes the flows admitted to it by
// the earlier versions (active and pending), and keeps the flows to the
// addresses it holds and the other scope's.
func TestTriggerPinSuperseded(t *testing.T) {
	r := newTriggerRig(t)
	v1 := r.pin(t, r.a, "app.example.com", "203.0.113.7")
	r.pin(t, r.b, "app.example.com", "203.0.113.7")
	old := r.open(t, r.a, "app.example.com", 443)
	oldPending := r.pending(t, r.a, "app.example.com", 443)
	otherScope := r.open(t, r.b, "app.example.com", 443)
	otherScopePending := r.pending(t, r.b, "app.example.com", 443)

	// The name moves; the operator approves the new address (the real API).
	r.res.set("app.example.com", "203.0.113.9")
	id := openTargetRow(t, r.m.pg, r.a, "app.example.com", "203.0.113.9")
	if code, out := r.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id), `{"decision":"allowed"}`); code != 200 {
		t.Fatalf("decide: %d %v", code, out)
	}
	pins, err := r.m.pg.ActiveTargetPins(r.a, "app.example.com", 443)
	if err != nil || len(pins) != 1 || pins[0].Version != v1.Version+1 || len(pins[0].PinnedIPs) != 2 {
		t.Fatalf("v2: %+v %v", pins, err)
	}
	v2 := pins[0]
	if !old.get() {
		t.Fatal("a superseding approval that holds the address closed the flow")
	}
	fresh := r.open(t, r.a, "app.example.com", 443)
	freshPending := r.pending(t, r.a, "app.example.com", 443)

	// A version that no longer holds .7 (the observer as an approval would
	// call it).
	v3 := *v2
	v3.ID, v3.Version, v3.PinnedIPs = v2.ID+1, v2.Version+1, []string{"203.0.113.9"}
	r.m.pinChangedFlows(&v3)
	r.expect(t, []rigFlow{old}, []rigPending{oldPending},
		[]rigFlow{fresh, otherScope}, []rigPending{freshPending, otherScopePending})
}

// setExemptions replaces the stored exemption list through the API; the
// previous list comes back when the test ends.
func (r *triggerRig) setExemptions(t *testing.T, list ...string) {
	t.Helper()
	body := `{"exemptions":[`
	for n, e := range list {
		host, port, _ := net.SplitHostPort(e)
		if n > 0 {
			body += ","
		}
		body += fmt.Sprintf(`{"host":%q,"port":%s}`, host, port)
	}
	if code, out := r.do(t, "PUT", "/api/target-gate/exemptions", body+"]}"); code != 200 {
		t.Fatalf("set exemptions: %d %v", code, out)
	}
}

func (r *triggerRig) keepExemptions(t *testing.T) {
	t.Helper()
	prev, _, err := r.m.interceptor.Exemptions()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _, _ = r.m.interceptor.SetExemptions(prev, "test") })
}

// Stored exemption removed: the flows it admitted are closed in every scope
// (active and pending); another exemption's and a pin's keep working.
func TestTriggerExemptionRemoved(t *testing.T) {
	r := newTriggerRig(t)
	r.keepExemptions(t)
	r.setExemptions(t, "pypi.example.org:443", "other.example.com:443")
	r.pin(t, r.a, "app.example.com", "203.0.113.7")
	activeA := r.open(t, r.a, "pypi.example.org", 443)
	pendingA := r.pending(t, r.a, "pypi.example.org", 443)
	activeB := r.open(t, r.b, "pypi.example.org", 443)
	pendingB := r.pending(t, r.b, "pypi.example.org", 443)
	otherExemption := r.open(t, r.b, "other.example.com", 443)
	otherExemptionPending := r.pending(t, r.a, "other.example.com", 443)
	pinned := r.open(t, r.a, "app.example.com", 443)
	pinnedPending := r.pending(t, r.a, "app.example.com", 443)

	r.setExemptions(t, "other.example.com:443")
	r.expect(t, []rigFlow{activeA, activeB}, []rigPending{pendingA, pendingB},
		[]rigFlow{otherExemption, pinned}, []rigPending{otherExemptionPending, pinnedPending})
}

// Recon source removed (D6): the flows it admitted are closed in every
// scope (active and pending); another recon source's and a pin's keep
// working.
func TestTriggerReconSourceRemoved(t *testing.T) {
	r := newTriggerRig(t)
	clearRecon := func() {
		list, _ := r.m.pg.ListReconSources()
		for _, s := range list {
			_, _ = r.m.pg.RemoveReconSource(s.ID, "test")
		}
	}
	clearRecon()
	t.Cleanup(clearRecon)
	add := func(host string) float64 {
		code, out := r.do(t, "POST", "/api/target-gate/recon-sources", fmt.Sprintf(`{"host":%q,"port":443}`, host))
		src, _ := out["recon_source"].(map[string]any)
		if code != 201 || src == nil {
			t.Fatalf("add %s: %d %v", host, code, out)
		}
		return src["id"].(float64)
	}
	crt := add("crt.example.net")
	add("other.example.com")
	r.pin(t, r.a, "app.example.com", "203.0.113.7")
	activeA := r.open(t, r.a, "crt.example.net", 443)
	pendingA := r.pending(t, r.a, "crt.example.net", 443)
	activeB := r.open(t, r.b, "crt.example.net", 443)
	pendingB := r.pending(t, r.b, "crt.example.net", 443)
	otherRecon := r.open(t, r.b, "other.example.com", 443)
	otherReconPending := r.pending(t, r.a, "other.example.com", 443)
	pinned := r.open(t, r.a, "app.example.com", 443)
	pinnedPending := r.pending(t, r.a, "app.example.com", 443)

	if code, out := r.do(t, "DELETE", fmt.Sprintf("/api/target-gate/recon-sources/%d", int64(crt)), ""); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	r.expect(t, []rigFlow{activeA, activeB}, []rigPending{pendingA, pendingB},
		[]rigFlow{otherRecon, pinned}, []rigPending{otherReconPending, pinnedPending})
}

// Block rule added or the scope's rules changed: every open or pending flow
// of the scopes the change applies to is decided again by the gate (on the
// addresses it admitted, without side effects); those it now refuses are
// closed (active) or refused at the dial (pending), the others keep
// working.
func TestTriggerRuleChangedRecheck(t *testing.T) {
	t.Run("global block rule", func(t *testing.T) {
		r := newTriggerRig(t)
		for _, s := range []db.TargetScopeRef{r.a, r.b} {
			r.pin(t, s, "app.example.com", "203.0.113.7")
			r.pin(t, s, "other.example.com", "203.0.113.8")
		}
		activeA, pendingA := r.open(t, r.a, "app.example.com", 443), r.pending(t, r.a, "app.example.com", 443)
		activeB, pendingB := r.open(t, r.b, "app.example.com", 443), r.pending(t, r.b, "app.example.com", 443)
		keptA, keptPendingA := r.open(t, r.a, "other.example.com", 443), r.pending(t, r.a, "other.example.com", 443)
		keptB := r.open(t, r.b, "other.example.com", 443)
		code, out := r.do(t, "POST", "/api/asset-intercept/rules", `{"enabled":true,"kind":"exact_ip","pattern":"203.0.113.7","note":"out of scope"}`)
		if code != 200 {
			t.Fatalf("add rule: %d %v", code, out)
		}
		t.Cleanup(func() { _ = r.m.pg.DeleteAssetInterceptRule(int64(out["id"].(float64))) })
		r.expect(t, []rigFlow{activeA, activeB}, []rigPending{pendingA, pendingB},
			[]rigFlow{keptA, keptB}, []rigPending{keptPendingA})
	})
	t.Run("task block rule", func(t *testing.T) {
		r := newTriggerRig(t)
		for _, s := range []db.TargetScopeRef{r.a, r.b} {
			r.pin(t, s, "app.example.com", "203.0.113.7")
		}
		r.pin(t, r.a, "other.example.com", "203.0.113.8")
		active, pending := r.open(t, r.a, "app.example.com", 443), r.pending(t, r.a, "app.example.com", 443)
		otherHost, otherHostPending := r.open(t, r.a, "other.example.com", 443), r.pending(t, r.a, "other.example.com", 443)
		otherScope, otherScopePending := r.open(t, r.b, "app.example.com", 443), r.pending(t, r.b, "app.example.com", 443)
		code, out := r.do(t, "POST", fmt.Sprintf("/api/tasks/%d/intercept-rules", r.a.TaskID),
			`{"enabled":true,"action":"block","kind":"exact_domain","pattern":"app.example.com"}`)
		if code != 200 {
			t.Fatalf("add task rule: %d %v", code, out)
		}
		r.expect(t, []rigFlow{active}, []rigPending{pending},
			[]rigFlow{otherHost, otherScope}, []rigPending{otherHostPending, otherScopePending})
	})
	t.Run("target gate turned on", func(t *testing.T) {
		r := newTriggerRig(t)
		off := false
		open := taskRef(t, r.newTask(t, db.TaskCreateOptions{TargetGate: &off}))
		r.pin(t, open, "other.example.com", "203.0.113.8")
		r.pin(t, r.b, "app.example.com", "203.0.113.7")
		// Admitted while the gate was off: only the block rules applied.
		active, pending := r.open(t, open, "app.example.com", 443), r.pending(t, open, "app.example.com", 443)
		pinned, pinnedPending := r.open(t, open, "other.example.com", 443), r.pending(t, open, "other.example.com", 443)
		otherScope, otherScopePending := r.open(t, r.b, "app.example.com", 443), r.pending(t, r.b, "app.example.com", 443)
		if code, out := r.do(t, "PATCH", fmt.Sprintf("/api/tasks/%d", open.TaskID), `{"target_gate":true}`); code != 200 {
			t.Fatalf("gate on: %d %v", code, out)
		}
		r.expect(t, []rigFlow{active}, []rigPending{pending},
			[]rigFlow{pinned, otherScope}, []rigPending{pinnedPending, otherScopePending})
	})
}
