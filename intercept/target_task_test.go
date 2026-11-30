package intercept

import (
	"context"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// reconFake adds a recon-source list to the fake store.
type reconFake struct {
	*fakeStore
	keys map[string]int64
}

func (r reconFake) ReconSourceKeys() (map[string]int64, error) { return r.keys, nil }

func admit(g *gateFixture, addr string, o TaskConnOptions) (TaskAdmission, error) {
	return g.ic.AdmitTaskConnection(context.Background(), g.scope, "artex-proxy/connect", addr, o)
}

func taskRefused(t *testing.T, name string, err error, codes ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: admitted", name)
	}
	code, ok := IsTargetBlocked(err)
	if !ok || (len(codes) > 0 && !slices.Contains(codes, code)) {
		t.Fatalf("%s: %v (code %q), want one of %v", name, err, code, codes)
	}
}

// A pinned target is admitted with the addresses the decision compared, and
// the dial goes to those addresses only.
func TestAdmitTaskPinnedDialsComparedAddresses(t *testing.T) {
	g, rec := dialGate(t)
	srv, hits, port := pinnedServer(t, "pinned")
	p := atoiPort(t, port)
	g.res.set("app.example.com", "203.0.113.7")
	g.pin("app.example.com", p, "203.0.113.7")
	rec.route("203.0.113.7:"+port, srv.Listener.Addr().String())

	a, err := admit(g, "app.example.com:"+port, TaskConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if a.Cover != coverPin || !slices.Equal(a.Addrs, []string{"203.0.113.7"}) {
		t.Fatalf("admission %+v", a)
	}
	conn, err := g.ic.DialAdmitted(context.Background(), "tcp", a)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := rec.calls(); !slices.Equal(got, []string{"203.0.113.7:" + port}) {
		t.Fatalf("dialled %v", got)
	}
	_ = hits
	// An address outside the pin is not admitted.
	g.res.set("app.example.com", "203.0.113.99")
	_, err = admit(g, "app.example.com:"+port, TaskConnOptions{})
	taskRefused(t, "new address", err)
}

// Invariant: no second resolution between the decision and the dial. The
// resolver answers a different (unpinned, metadata) address on every later
// lookup; the connection still goes to the address the decision approved,
// and the name is looked up once.
func TestAdmitTaskNoSecondLookup(t *testing.T) {
	g, rec := dialGate(t)
	srv, _, port := pinnedServer(t, "ok")
	p := atoiPort(t, port)
	g.pin("app.example.com", p, "203.0.113.7").NameOnlyEffective = true // name-only: still bound to the compared addresses
	rec.route("203.0.113.7:"+port, srv.Listener.Addr().String())
	g.res.set("app.example.com", "203.0.113.7")
	a, err := admit(g, "app.example.com:"+port, TaskConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	g.res.set("app.example.com", "169.254.169.254") // a rebinding answer
	conn, err := g.ic.DialAdmitted(context.Background(), "tcp", a)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := rec.calls(); !slices.Equal(got, []string{"203.0.113.7:" + port}) {
		t.Fatalf("dialled %v, want the approved address only", got)
	}
	if n := g.res.lookups("app.example.com"); n != 1 {
		t.Fatalf("%d lookups, want 1", n)
	}
	if a.Cover != coverNameOnly {
		t.Fatalf("cover %q", a.Cover)
	}
}

// D7: a derived exemption (an LLM gateway, the search backend, a platform
// proxy) does not admit task traffic, while the platform's own dial still
// honours it.
func TestAdmitTaskDerivedExemptionNotHonoured(t *testing.T) {
	g, _ := dialGate(t)
	g.res.set("llm.example", "198.51.100.5")
	g.ic.SetDerivedExemptions(func() []string { return []string{"https://llm.example:443"} })
	_, err := admit(g, "llm.example:443", TaskConnOptions{})
	taskRefused(t, "derived exemption", err, TargetApprovalPending, TargetGateUnavailable)
	if g.res.lookups("llm.example") == 0 {
		t.Fatal("the derived name was not resolved: it was treated as exempt")
	}
	// A pin of the task does admit it.
	g.pin("llm.example", 443, "198.51.100.5")
	if a, err := admit(g, "llm.example:443", TaskConnOptions{}); err != nil || a.Cover != coverPin {
		t.Fatalf("pinned: %+v %v", a, err)
	}
}

// Stored exemptions (the package registries) keep admitting task traffic
// through the proxy, with the addresses compared.
func TestAdmitTaskStoredExemption(t *testing.T) {
	g, _ := dialGate(t)
	g.res.set("pypi.org", "151.101.0.223")
	g.store.exempt = []db.TargetExemption{{Host: "pypi.org", Port: 443}}
	a, err := admit(g, "pypi.org:443", TaskConnOptions{})
	if err != nil || a.Cover != coverStored || !slices.Equal(a.Addrs, []string{"151.101.0.223"}) {
		t.Fatalf("%+v %v", a, err)
	}
}

// D6: a recon source admits exactly its host and port, only through this
// path (task proxy connections), and only when its addresses are public.
func TestAdmitTaskReconSourceExactOnly(t *testing.T) {
	g, _ := dialGate(t)
	g.ic.targets = reconFake{fakeStore: g.store, keys: map[string]int64{"crt.sh:443": 41}}
	for _, h := range []string{"crt.sh", "api.crt.sh", "evil.crt.sh.attacker.test"} {
		g.res.set(h, "198.51.100.20")
	}
	a, err := admit(g, "crt.sh:443", TaskConnOptions{})
	if err != nil || a.Cover != coverRecon || !slices.Equal(a.Addrs, []string{"198.51.100.20"}) {
		t.Fatalf("recon source: %+v %v", a, err)
	}
	for _, addr := range []string{"crt.sh:80", "api.crt.sh:443", "evil.crt.sh.attacker.test:443"} {
		_, err := admit(g, addr, TaskConnOptions{})
		taskRefused(t, addr, err)
	}
	// Not for the in-process clients: the check of a tool call ignores it.
	if v := g.fetch("https://crt.sh/"); len(v.reqs) == 0 {
		t.Fatalf("the call gate honoured a recon source: %+v", v)
	}
	// A recon name that resolves to a private address does not hold.
	g.res.set("crt.sh", "10.1.2.3")
	_, err = admit(g, "crt.sh:443", TaskConnOptions{})
	taskRefused(t, "private recon answer", err)
	// A block rule still wins.
	g.res.set("crt.sh", "198.51.100.20")
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "crt.sh"}}
	_, err = admit(g, "crt.sh:443", TaskConnOptions{})
	taskRefused(t, "block rule", err, TargetRuleBlocked)
}

func TestValidateReconSource(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	long := strings.Repeat(label63+".", 3) + strings.Repeat("b", 61) // 253
	ok := map[string]string{
		"crt.sh": "crt.sh", "API.Example.COM.": "api.example.com", "198.51.100.20": "198.51.100.20",
		"a-b.example.com": "a-b.example.com", "_dmarc.example.com": "_dmarc.example.com",
		label63 + ".com": label63 + ".com", long: long, "bücher.de": "xn--bcher-kva.de",
	}
	for in, want := range ok {
		if got, err := ValidateReconSource(in, 443); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"*.crt.sh", ".crt.sh", "crt.*", "10.0.0.0/8", "https://crt.sh", "localhost", "10.0.0.1", "127.0.0.1", "169.254.169.254", "", "a b.com",
		// Invalid host names (validHostname, as for persisted exemptions).
		"user@crt.sh", "crt@sh.com", "crt\x00.sh", "crt\n.sh", "crt\x7f.sh", "a..b", "crt.sh..", "a.b..",
		"-crt.sh", "crt-.sh", "crt.-sh", "crt.sh-", strings.Repeat("a", 64) + ".com", long + "b", long + ".c",
		"crt!.sh", "crt%2e.sh", "crt:sh.com"} {
		if _, err := ValidateReconSource(bad, 443); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, p := range []int{0, -1, 65536} {
		if _, err := ValidateReconSource("crt.sh", p); err == nil {
			t.Errorf("port %d accepted", p)
		}
	}
}

// Behind the global egress proxy the upstream proxy picks the address:
// every pin is name-only, the admission records it.
func TestAdmitTaskViaUpstream(t *testing.T) {
	g, _ := dialGate(t)
	g.pin("app.example.com", 443, "203.0.113.7")
	g.res.set("app.example.com", "203.0.113.50")
	_, err := admit(g, "app.example.com:443", TaskConnOptions{})
	taskRefused(t, "direct, new address", err)
	a, err := admit(g, "app.example.com:443", TaskConnOptions{ViaUpstream: true})
	if err != nil || a.Cover != coverNameOnly || !a.ViaUpstream {
		t.Fatalf("%+v %v", a, err)
	}
	// The in-process upstream check does not decide for the proxy.
	g.ic.SetUpstreamProxyCheck(func() bool { return true })
	_, err = admit(g, "app.example.com:443", TaskConnOptions{})
	taskRefused(t, "interceptor proxy check ignored", err)
}

// With the scope's gate off, the block rules still apply, on the name and on
// the fresh addresses, and the connection goes to those addresses.
func TestAdmitTaskGateOff(t *testing.T) {
	g, _ := dialGate(t)
	g.scope.Enabled = func() bool { return false }
	g.res.set("app.example.com", "203.0.113.7")
	a, err := admit(g, "app.example.com:8080", TaskConnOptions{})
	if err != nil || a.Cover != coverGateOff || !slices.Equal(a.Addrs, []string{"203.0.113.7"}) {
		t.Fatalf("%+v %v", a, err)
	}
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "cidr", Pattern: "203.0.113.0/24"}}
	_, err = admit(g, "app.example.com:8080", TaskConnOptions{})
	taskRefused(t, "gate off, rule on the address", err, TargetRuleBlocked)
}

func TestAdmitTaskBadAddress(t *testing.T) {
	g, _ := dialGate(t)
	for _, addr := range []string{"no-port", "app.example.com:0", "10.0.0.0/8:80"} {
		_, err := admit(g, addr, TaskConnOptions{})
		taskRefused(t, addr, err, TargetGateUnavailable)
	}
	if _, err := (*Interceptor)(nil).AdmitTaskConnection(context.Background(), g.scope, "x", "a.example:1", TaskConnOptions{}); err == nil {
		t.Fatal("nil interceptor admitted")
	}
	if _, err := g.ic.DialAdmitted(context.Background(), "tcp", TaskAdmission{Host: "a", Port: 1}); err == nil {
		t.Fatal("empty admission dialled")
	}
	u, err := TaskAdmission{Addrs: []string{"2001:db8::1", "203.0.113.7"}, Port: 53}.UDP4Addr()
	if err != nil || u.String() != "203.0.113.7:"+strconv.Itoa(53) {
		t.Fatalf("udp4 %v %v", u, err)
	}
	if !strings.Contains(NewTargetRefusal(TargetGateUnavailable, "x:1", "why").Error(), "why") {
		t.Fatal("refusal text")
	}
}

// Against PostgreSQL: an unpinned task connection opens the durable request
// (no wait), connects nowhere, and the recon source in the database admits
// its exact host and port.
func TestAdmitTaskPGRequestAndRecon(t *testing.T) {
	d := targetTestDB(t)
	ic, res, rec := pgDialGate(t, d)
	res.set("new.example.com", "203.0.113.40")
	res.set("crt.sh", "198.51.100.20")
	clearRecon := func() {
		list, _ := d.ListReconSources()
		for _, r := range list {
			_, _ = d.RemoveReconSource(r.ID, "test")
		}
	}
	clearRecon()
	t.Cleanup(clearRecon)
	scope := taskScope(t, d, ic, time.Minute)
	_, err := ic.AdmitTaskConnection(t.Context(), scope, "artex-proxy/connect", "new.example.com:443", TaskConnOptions{})
	taskRefused(t, "unpinned", err, TargetApprovalPending)
	if len(openRows(t, d, scope)) != 1 || len(rec.calls()) != 0 {
		t.Fatalf("open requests %v, dials %v", openRows(t, d, scope), rec.calls())
	}
	_, err = ic.AdmitTaskConnection(t.Context(), scope, "artex-proxy/connect", "crt.sh:443", TaskConnOptions{})
	taskRefused(t, "recon source not listed yet", err, TargetApprovalPending)
	if _, err := d.AddReconSource("crt.sh", 443, "", "operator"); err != nil {
		t.Fatal(err)
	}
	a, err := ic.AdmitTaskConnection(t.Context(), scope, "artex-proxy/connect", "crt.sh:443", TaskConnOptions{})
	if err != nil || a.Cover != coverRecon {
		t.Fatalf("recon source: %+v %v", a, err)
	}
	_, err = ic.AdmitTaskConnection(t.Context(), scope, "artex-proxy/connect", "crt.sh:8443", TaskConnOptions{})
	taskRefused(t, "other port", err, TargetApprovalPending)
}

// An admission reports what admitted it (the connection registry matches
// the revocations of design 5.7.1 on it): the pin's id, version and key
// (also a pin on port 0, also name-only), the stored exemption's key, the
// recon source's id; nothing for a scope whose gate is off.
func TestAdmitTaskReportsWhatAdmitted(t *testing.T) {
	g, _ := dialGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.res.set("any.example.com", "203.0.113.8")
	g.res.set("pypi.org", "151.101.0.223")
	g.res.set("crt.sh", "198.51.100.20")
	g.pin("app.example.com", 443, "203.0.113.7")
	p0 := g.pin("any.example.com", 0, "203.0.113.8")
	p0.Version = 3
	g.store.exempt = []db.TargetExemption{{Host: "pypi.org", Port: 443}}
	g.ic.targets = reconFake{fakeStore: g.store, keys: map[string]int64{"crt.sh:443": 41}}
	cases := []struct {
		addr string
		o    TaskConnOptions
		want TaskAdmission
	}{
		{"app.example.com:443", TaskConnOptions{}, TaskAdmission{Cover: coverPin, PinID: 1, PinVersion: 1, PinHost: "app.example.com", PinPort: 443}},
		{"app.example.com:443", TaskConnOptions{ViaUpstream: true}, TaskAdmission{Cover: coverNameOnly, PinID: 1, PinVersion: 1, PinHost: "app.example.com", PinPort: 443}},
		{"any.example.com:8443", TaskConnOptions{}, TaskAdmission{Cover: coverPin, PinID: 2, PinVersion: 3, PinHost: "any.example.com", PinPort: 0}},
		{"pypi.org:443", TaskConnOptions{}, TaskAdmission{Cover: coverStored, Exemption: "pypi.org:443"}},
		{"crt.sh:443", TaskConnOptions{}, TaskAdmission{Cover: coverRecon, ReconID: 41}},
	}
	for _, c := range cases {
		a, err := admit(g, c.addr, c.o)
		if err != nil {
			t.Fatalf("%s: %v", c.addr, err)
		}
		got := TaskAdmission{Cover: a.Cover, PinID: a.PinID, PinVersion: a.PinVersion, PinHost: a.PinHost, PinPort: a.PinPort,
			Exemption: a.Exemption, ReconID: a.ReconID}
		if !reflect.DeepEqual(got, c.want) || len(a.Addrs) != 1 {
			t.Fatalf("%s %+v: %+v, want %+v", c.addr, c.o, a, c.want)
		}
	}
	g.scope.Enabled = func() bool { return false }
	a, err := admit(g, "app.example.com:443", TaskConnOptions{})
	if err != nil || a.Cover != coverGateOff || a.PinID != 0 || a.Exemption != "" || a.ReconID != 0 {
		t.Fatalf("gate off: %+v %v", a, err)
	}
}

// A re-check decides an admission again on the addresses it admitted,
// without side effects: nothing is resolved, logged or requested. It refuses
// once a block rule matches the name or an admitted address, once the pin
// is gone (approval pending, no request), and with the scope's gate turned
// on for an admission made while it was off; a scope whose gate is off gets
// the block rules only.
func TestRecheckTaskAdmission(t *testing.T) {
	g, _ := dialGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	pin := g.pin("app.example.com", 443, "203.0.113.7")
	a, err := admit(g, "app.example.com:443", TaskConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	recheck := func() error {
		return g.ic.RecheckTaskAdmission(context.Background(), g.scope, "artex-proxy/connect", a)
	}
	lookups, logged := g.res.lookups("app.example.com"), len(g.store.outcomes())
	// The name moved to an address no pin holds: the flow is connected to
	// the admitted one, which still passes.
	g.res.set("app.example.com", "198.51.100.66")
	if err := recheck(); err != nil {
		t.Fatalf("unchanged policy: %v", err)
	}
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_ip", Pattern: "203.0.113.7"}}
	taskRefused(t, "rule on the admitted address", recheck(), TargetRuleBlocked)
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "app.example.com"}}
	taskRefused(t, "rule on the name", recheck(), TargetRuleBlocked)
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_ip", Pattern: "198.51.100.66"}}
	if err := recheck(); err != nil {
		t.Fatalf("a rule on an address the flow does not reach: %v", err)
	}
	g.store.rules = nil
	pin.Status = db.TargetPinRevoked
	taskRefused(t, "pin revoked", recheck(), TargetApprovalPending)
	if g.res.lookups("app.example.com") != lookups || len(g.store.outcomes()) != logged {
		t.Fatalf("side effects: lookups %d->%d, logged %v", lookups, g.res.lookups("app.example.com"), g.store.outcomes())
	}
	// Admitted while the gate was off, re-checked with it on: no pin covers it.
	g.scope.Enabled = func() bool { return false }
	off, err := admit(g, "other.example.com:443", TaskConnOptions{})
	if err == nil {
		t.Fatal("unresolvable name admitted")
	}
	g.res.set("other.example.com", "203.0.113.8")
	if off, err = admit(g, "other.example.com:443", TaskConnOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := g.ic.RecheckTaskAdmission(context.Background(), g.scope, "x", off); err != nil {
		t.Fatalf("gate still off: %v", err)
	}
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "cidr", Pattern: "203.0.113.0/24"}}
	taskRefused(t, "gate off, rule on the address", g.ic.RecheckTaskAdmission(context.Background(), g.scope, "x", off), TargetRuleBlocked)
	g.store.rules = nil
	g.scope.Enabled = func() bool { return true }
	taskRefused(t, "gate turned on", g.ic.RecheckTaskAdmission(context.Background(), g.scope, "x", off), TargetApprovalPending)
	taskRefused(t, "no address", g.ic.RecheckTaskAdmission(context.Background(), g.scope, "x", TaskAdmission{Host: "app.example.com", Port: 443}), TargetGateUnavailable)
}
