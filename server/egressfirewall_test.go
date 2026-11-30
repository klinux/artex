package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egressfw"
)

// fakeKernel is a firewallBackend that records every transaction and
// answers Inspect with the state the firewall expects, unless tampered.
type fakeKernel struct {
	mu      sync.Mutex
	scripts []string
	// fail, when set, fails the transactions it returns true for.
	fail func(script string) bool
	// absent makes Inspect report a missing table.
	absent bool
	fw     *taskFirewall
}

func (k *fakeKernel) backend() firewallBackend {
	return firewallBackend{
		apply: func(_ context.Context, script string) error {
			k.mu.Lock()
			defer k.mu.Unlock()
			if k.fail != nil && k.fail(script) {
				return errors.New("nft: Operation not permitted")
			}
			k.scripts = append(k.scripts, script)
			if strings.Contains(script, "delete table inet "+firewallTable) {
				k.absent = false
			}
			return nil
		},
		inspect: func(context.Context, string) (egressfw.State, error) {
			k.mu.Lock()
			defer k.mu.Unlock()
			if k.absent {
				return egressfw.State{}, egressfw.ErrTableAbsent
			}
			return k.fw.expectedLocked(), nil // called under fw.mu
		},
	}
}

func (k *fakeKernel) last() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.scripts) == 0 {
		return ""
	}
	return k.scripts[len(k.scripts)-1]
}

func (k *fakeKernel) count() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.scripts)
}

// fakePins is a firewallSource over in-memory pins.
type fakePins struct {
	mu       sync.Mutex
	active   []firewallScope
	pins     map[pgdb.TargetScopeRef][]*pgdb.TargetPin
	rules    []pgdb.AssetInterceptRule
	nameOnly bool
	err      error
}

func (f *fakePins) source() firewallSource {
	return firewallSource{
		active: func(context.Context) ([]firewallScope, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return append([]firewallScope(nil), f.active...), f.err
		},
		pins: func(_ context.Context, s pgdb.TargetScopeRef) ([]*pgdb.TargetPin, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return append([]*pgdb.TargetPin(nil), f.pins[s]...), f.err
		},
		blockRules: func(context.Context, pgdb.TargetScopeRef) ([]pgdb.AssetInterceptRule, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.rules, nil
		},
		nameOnly: func() bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.nameOnly
		},
	}
}

func (f *fakePins) set(s pgdb.TargetScopeRef, pins ...*pgdb.TargetPin) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pins[s] = pins
}

func pin(host string, port int, ips ...string) *pgdb.TargetPin {
	return &pgdb.TargetPin{Host: host, Port: port, PinnedIPs: ips, Status: pgdb.TargetPinActive, Version: 1}
}

type failClosedLog struct {
	mu   sync.Mutex
	uids []uint32
}

func (l *failClosedLog) hook(uid uint32, _ *pgdb.TargetScopeRef, _ string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.uids = append(l.uids, uid)
}

func (l *failClosedLog) got() []uint32 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]uint32(nil), l.uids...)
}

var (
	fwTaskA = pgdb.TargetScopeRef{TaskID: 1}
	fwTaskB = pgdb.TargetScopeRef{TaskID: 2}
)

func testFirewall(t *testing.T, enforce bool) (*taskFirewall, *fakeKernel, *fakePins, *failClosedLog) {
	t.Helper()
	k := &fakeKernel{}
	src := &fakePins{pins: map[pgdb.TargetScopeRef][]*pgdb.TargetPin{}}
	fc := &failClosedLog{}
	fw := newTaskFirewall(firewallOptions{
		Enforce:  enforce,
		Policed:  []egressfw.UIDRange{{First: 20000, Last: 29999}, {First: 10001, Last: 10001}},
		Untasked: 10001,
		Locals: func() (tcp, udp []netip.AddrPort) {
			return []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:8788")}, nil
		},
		Resolvers:  []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53")},
		Deny:       []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16")},
		Source:     src.source(),
		Backend:    k.backend(),
		FailClosed: fc.hook,
	})
	k.fw = fw
	return fw, k, src, fc
}

func TestPinAllows(t *testing.T) {
	cfg := egressfw.Config{Table: firewallTable, Policed: []egressfw.UIDRange{{First: 20000, Last: 29999}},
		Deny: []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16")}}
	nameOnly := pin("cdn.example", 443, "198.51.100.1")
	nameOnly.NameOnlyEffective = true
	revoked := pin("old.example", 0, "198.51.100.2")
	revoked.Status = pgdb.TargetPinRevoked
	pins := []*pgdb.TargetPin{
		pin("host.example", 0, "203.0.113.10", "2001:db8::10"),
		pin("api.example", 8443, "203.0.113.20"),
		pin("10.20.0.0/24", 0, "10.20.0.0/24"),
		pin("203.0.113.30", 22, "::ffff:203.0.113.30"),
		nameOnly,
		revoked,
		pin("blocked.example", 0, "203.0.113.40"),
		pin("mixed.example", 0, "203.0.113.50", "203.0.113.51"),
		pin("internal.example", 0, "172.18.0.9"),
		pin("lo.example", 0, "127.0.0.1"),
		pin("junk.example", 0, "not-an-ip"),
	}
	rules := []pgdb.AssetInterceptRule{
		{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"},
		{Enabled: true, Kind: "exact_ip", Pattern: "203.0.113.51"},
	}
	allow, dropped := pinAllows(cfg, pins, rules, false)
	var got []string
	for _, a := range allow {
		got = append(got, allowKey(a))
	}
	want := []string{
		"10.20.0.0/24|0|0",
		"2001:db8::10/128|0|0",
		"203.0.113.10/32|0|0",
		"203.0.113.20/32|0|8443",
		"203.0.113.30/32|0|22",
		"203.0.113.50/32|0|0",
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("allow:\n got %q\nwant %q", got, want)
	}
	joined := strings.Join(dropped, "\n")
	for _, w := range []string{"blocked.example", "203.0.113.51 blocked", "internal.example", "lo.example", "not-an-ip"} {
		if !strings.Contains(joined, w) {
			t.Errorf("dropped lacks %q:\n%s", w, joined)
		}
	}
	if allow, _ := pinAllows(cfg, pins, nil, true); len(allow) != 0 {
		t.Fatalf("behind the global egress proxy every pin is name-only: %v", allow)
	}
}

// TestPinAllowsRangeOverlap: a block rule anywhere inside a pinned network
// takes the whole network out of the direct allow list, whatever the rule's
// spelling; a rule outside it leaves it in.
func TestPinAllowsRangeOverlap(t *testing.T) {
	cfg := egressfw.Config{Table: firewallTable, Policed: []egressfw.UIDRange{{First: 20000, Last: 29999}}}
	cases := []struct {
		name string
		rule pgdb.AssetInterceptRule
		pin  string
		kept bool
	}{
		{"cidr inside the pinned network", pgdb.AssetInterceptRule{Kind: "cidr", Pattern: "10.20.1.0/24"}, "10.20.0.0/16", false},
		{"exact_ip inside the pinned network", pgdb.AssetInterceptRule{Kind: "exact_ip", Pattern: "10.20.3.4"}, "10.20.0.0/16", false},
		{"cidr partly overlapping", pgdb.AssetInterceptRule{Kind: "cidr", Pattern: "10.20.254.0/23"}, "10.20.255.0/24", false},
		{"cidr holding the pin", pgdb.AssetInterceptRule{Kind: "cidr", Pattern: "10.0.0.0/8"}, "10.20.0.0/16", false},
		{"cidr outside", pgdb.AssetInterceptRule{Kind: "cidr", Pattern: "10.21.0.0/16"}, "10.20.0.0/16", true},
		{"exact_ip outside", pgdb.AssetInterceptRule{Kind: "exact_ip", Pattern: "10.21.3.4"}, "10.20.0.0/16", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.rule.Enabled = true
			allow, dropped := pinAllows(cfg, []*pgdb.TargetPin{pin(c.pin, 0, c.pin)}, []pgdb.AssetInterceptRule{c.rule}, false)
			if kept := len(allow) == 1; kept != c.kept {
				t.Fatalf("kept %v, want %v: allow %v, dropped %q", kept, c.kept, allow, dropped)
			}
			if !c.kept && (len(dropped) != 1 || !strings.Contains(dropped[0], "blocked by an asset rule")) {
				t.Fatalf("dropped %q", dropped)
			}
		})
	}
}

func TestFirewallReconcileAndEnsure(t *testing.T) {
	ctx := context.Background()
	fw, k, src, _ := testFirewall(t, true)
	if err := fw.spawnAllowed(20001); err == nil {
		t.Fatal("before the table is installed no process may start in on")
	}
	src.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	src.set(fwTaskA, pin("host.example", 0, "203.0.113.10"))
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	full := k.last()
	for _, w := range []string{"delete table inet artex_egress", "20001 : jump t20001", "203.0.113.10", "127.0.0.1 . 8788",
		"127.0.0.11 . 53", "172.18.0.0/16", "add element inet artex_egress generation { 1 }", "meta skuid { 20000-29999, 10001 } jump policed"} {
		if !strings.Contains(full, w) {
			t.Errorf("start-up render lacks %q:\n%s", w, full)
		}
	}
	if strings.Contains(full, "policed \" level info\n\t\taccept") || strings.Contains(full, "counter accept") {
		t.Fatalf("on must not render the audit verdicts:\n%s", full)
	}
	if err := fw.spawnAllowed(20001); err != nil {
		t.Fatal(err)
	}
	// Installed at start-up: ensure is a no-op.
	n := k.count()
	if err := fw.ensureScope(ctx, fwTaskA, 20001); err != nil || k.count() != n {
		t.Fatalf("ensure of an installed uid: %v, %d transactions", err, k.count()-n)
	}
	// A fresh uid gets its chain.
	src.set(fwTaskB, pin("b.example", 443, "198.51.100.7"))
	if err := fw.ensureScope(ctx, fwTaskB, 20002); err != nil {
		t.Fatal(err)
	}
	up := k.last()
	for _, w := range []string{"add element inet artex_egress t20002_port4 { 198.51.100.7 . tcp . 443, 198.51.100.7 . udp . 443 }",
		"add element inet artex_egress dispatch { 20002 : jump t20002 }", "generation { 2 }"} {
		if !strings.Contains(up, w) {
			t.Errorf("install lacks %q:\n%s", w, up)
		}
	}
	if strings.Contains(up, "delete table") {
		t.Fatal("an install must not touch the other tasks")
	}
	if d, err := fw.check(ctx); len(d) != 0 || err != nil {
		t.Fatalf("check after install: %v %v", d, err)
	}
}

func TestFirewallRefreshUpdatesOnlyOnChange(t *testing.T) {
	ctx := context.Background()
	fw, k, src, _ := testFirewall(t, true)
	src.active = []firewallScope{{UID: 20001, Scope: fwTaskA}, {UID: 20002, Scope: fwTaskB}}
	src.set(fwTaskA, pin("host.example", 0, "203.0.113.10"))
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	n := k.count()
	fw.refreshScope(ctx, fwTaskA, "nothing changed")
	if k.count() != n {
		t.Fatal("an unchanged pin list must not render")
	}
	// Approval: the new address reaches only task A's sets, in one transaction.
	src.set(fwTaskA, pin("host.example", 0, "203.0.113.10", "203.0.113.11"))
	fw.refreshScope(ctx, fwTaskA, "pin approved")
	if k.count() != n+1 {
		t.Fatalf("%d transactions", k.count()-n)
	}
	up := k.last()
	if !strings.Contains(up, "flush set inet artex_egress t20001_any4") || !strings.Contains(up, "203.0.113.10, 203.0.113.11") || strings.Contains(up, "t20002") {
		t.Fatalf("update:\n%s", up)
	}
	// Revocation.
	src.set(fwTaskA)
	fw.refreshScope(ctx, fwTaskA, "pin revoked")
	if up := k.last(); !strings.Contains(up, "flush set inet artex_egress t20001_any4") || strings.Contains(up, "203.0.113.") {
		t.Fatalf("revocation:\n%s", up)
	}
	// The global egress proxy makes every pin name-only.
	src.set(fwTaskB, pin("b.example", 0, "198.51.100.7"))
	fw.refreshAll(ctx, "rules")
	if !strings.Contains(k.last(), "198.51.100.7") {
		t.Fatal("refreshAll must reach task B")
	}
	src.nameOnly = true
	fw.refreshAll(ctx, "global egress proxy changed")
	if strings.Contains(k.last(), "198.51.100.7") {
		t.Fatalf("behind the global proxy the sets are empty:\n%s", k.last())
	}
}

func TestFirewallTeardownSeam(t *testing.T) {
	ctx := context.Background()
	fw, _, src, _ := testFirewall(t, true)
	var torn []string
	fw.o.Teardown = func(_ context.Context, uid uint32, removed, _ []egressfw.Allow) error {
		for _, a := range removed {
			torn = append(torn, allowKey(a))
		}
		return nil
	}
	src.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.10", "203.0.113.11"))
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.11"))
	fw.refreshScope(ctx, fwTaskA, "pin revoked")
	if strings.Join(torn, " ") != "203.0.113.10/32|0|0" {
		t.Fatalf("teardown got %q", torn)
	}
	torn = nil
	if err := fw.removeUID(ctx, 20001); err != nil {
		t.Fatal(err)
	}
	if strings.Join(torn, " ") != "203.0.113.11/32|0|0" {
		t.Fatalf("teardown on release got %q", torn)
	}
}

// TestFirewallTeardownKeepAndAudit: the teardown gets the uid's current
// allow list as keep, also after a full render that narrows; audit tears
// nothing down.
func TestFirewallTeardownKeepAndAudit(t *testing.T) {
	ctx := context.Background()
	fw, _, src, _ := testFirewall(t, true)
	type call struct{ removed, keep string }
	var calls []call
	fw.o.Teardown = func(_ context.Context, uid uint32, removed, keep []egressfw.Allow) error {
		var r, k []string
		for _, a := range removed {
			r = append(r, allowKey(a))
		}
		for _, a := range keep {
			k = append(k, allowKey(a))
		}
		calls = append(calls, call{strings.Join(r, " "), strings.Join(k, " ")})
		return nil
	}
	src.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.10", "203.0.113.11"))
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("a first render tears nothing down: %v", calls)
	}
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.11"))
	fw.refreshScope(ctx, fwTaskA, "pin revoked")
	if len(calls) != 1 || calls[0] != (call{"203.0.113.10/32|0|0", "203.0.113.11/32|0|0"}) {
		t.Fatalf("refresh: %v", calls)
	}
	// A full render that narrows (the pin revoked while no update ran).
	src.set(fwTaskA)
	if err := fw.reconcile(ctx, "periodic reconciliation"); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[1] != (call{"203.0.113.11/32|0|0", ""}) {
		t.Fatalf("reconcile: %v", calls)
	}

	audit, _, asrc, _ := testFirewall(t, false)
	audit.o.Teardown = fw.o.Teardown
	asrc.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	asrc.set(fwTaskA, pin("a.example", 0, "203.0.113.10"))
	if err := audit.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	asrc.set(fwTaskA)
	audit.refreshScope(ctx, fwTaskA, "pin revoked")
	if err := audit.removeUID(ctx, 20001); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 {
		t.Fatalf("audit must tear nothing down: %v", calls[2:])
	}
}

// TestFirewallTeardownFailure: a teardown that keeps failing is retried,
// then the uid fails closed (narrowing update, narrowing full render) or
// the release's network step fails.
func TestFirewallTeardownFailure(t *testing.T) {
	saved := firewallTeardownBackoff
	firewallTeardownBackoff = []time.Duration{0, 0}
	t.Cleanup(func() { firewallTeardownBackoff = saved })
	ctx := context.Background()
	fw, _, src, fc := testFirewall(t, true)
	tries := 0
	fw.o.Teardown = func(context.Context, uint32, []egressfw.Allow, []egressfw.Allow) error {
		tries++
		return errors.New("ctnetlink: simulated failure")
	}
	src.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.10", "203.0.113.11"))
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.11"))
	fw.refreshScope(ctx, fwTaskA, "pin revoked")
	if tries != 3 {
		t.Fatalf("tries: %d, want 3 (one and two retries)", tries)
	}
	if got := fc.got(); len(got) != 1 || got[0] != 20001 {
		t.Fatalf("failed closed: %v", got)
	}
	if err := fw.spawnAllowed(20001); err == nil || !strings.Contains(err.Error(), "could not be ended") {
		t.Fatalf("no process may start after a failed teardown: %v", err)
	}
	// The set itself was narrowed: the failure is in the teardown only.
	if a := fw.tasks[20001].Allow; len(a) != 1 || allowKey(a[0]) != "203.0.113.11/32|0|0" {
		t.Fatalf("allow after the failed teardown: %v", a)
	}
	// A full render that narrows fails the uid closed after it succeeded.
	src.set(fwTaskA)
	if err := fw.reconcile(ctx, "periodic reconciliation"); err != nil {
		t.Fatal(err)
	}
	if got := fc.got(); len(got) != 2 || got[1] != 20001 {
		t.Fatalf("reconcile teardown failure must fail the uid closed: %v", got)
	}
	if fw.spawnAllowed(20001) == nil {
		t.Fatal("the failure survives the render that found it")
	}
	// Release: the network step fails (the uid is then reaped, quarantined).
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.12"))
	if err := fw.reconcile(ctx, "periodic reconciliation"); err != nil {
		t.Fatal(err)
	}
	if err := fw.removeUID(ctx, 20001); err == nil || !strings.Contains(err.Error(), "direct flows") {
		t.Fatalf("release with a failing teardown: %v", err)
	}
}

// TestFirewallTeardownProbe: in `on` a failed teardown probe keeps the
// firewall unhealthy (no process starts, every uid fails closed) until the
// watchdog's next render passes it; in audit it is logged once.
func TestFirewallTeardownProbe(t *testing.T) {
	ctx := context.Background()
	fw, _, src, fc := testFirewall(t, true)
	probes := 0
	probeErr := egressfw.ErrDestroyUnsupported
	fw.o.Probe = func() error { probes++; return probeErr }
	src.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.10"))
	if err := fw.reconcile(ctx, "start-up"); err == nil || !strings.Contains(err.Error(), "SOCK_DESTROY") {
		t.Fatalf("start-up with a failing probe: %v", err)
	}
	if err := fw.spawnAllowed(20001); err == nil {
		t.Fatal("no process may start while the teardown does not work")
	}
	if err := fw.spawnAllowed(10001); err == nil {
		t.Fatal("nor the untasked executor")
	}
	if got := fc.got(); len(got) != 2 {
		t.Fatalf("every policed uid fails closed: %v", got)
	}
	// Policed uids that are not active but run a process (a released uid
	// whose process outlived its release) are reaped too, once each.
	fw.o.LiveUIDs = func(policed func(uint32) bool) ([]uint32, error) {
		var out []uint32
		for _, uid := range []uint32{0, 1000, 20001, 20007, 10001, 30000} {
			if policed(uid) {
				out = append(out, uid)
			}
		}
		return out, nil
	}
	n := len(fc.got())
	if _, err := fw.check(ctx); err == nil {
		t.Fatal("the watchdog's render fails with the probe")
	}
	if got := fc.got()[n:]; fmt.Sprint(sortedU32(got)) != "[10001 20001 20007]" {
		t.Fatalf("watchdog failure: every policed uid with a chain, the untasked executor and the live inactive one, once each: %v", got)
	}
	// An enumeration that fails part way still reaps the uids it found.
	fw.o.LiveUIDs = func(func(uint32) bool) ([]uint32, error) {
		return []uint32{20009}, errors.New("read the status of pid 77: input/output error")
	}
	n = len(fc.got())
	if _, err := fw.check(ctx); err == nil {
		t.Fatal("the watchdog's render fails with the probe")
	}
	if got := fc.got()[n:]; fmt.Sprint(sortedU32(got)) != "[10001 20001 20009]" {
		t.Fatalf("a partial enumeration: the uid it found is reaped: %v", got)
	}
	probeErr = nil
	if _, err := fw.check(ctx); err != nil {
		t.Fatal(err)
	}
	if probes != 4 || fw.spawnAllowed(20001) != nil {
		t.Fatalf("the watchdog's render runs the probe again and recovers: %d probes, spawn %v", probes, fw.spawnAllowed(20001))
	}
	if err := fw.reconcile(ctx, "periodic reconciliation"); err != nil || probes != 4 {
		t.Fatalf("a passed probe is not run again: %d, %v", probes, err)
	}

	audit, _, asrc, afc := testFirewall(t, false)
	aprobes := 0
	audit.o.Probe = func() error { aprobes++; return egressfw.ErrDestroyUnsupported }
	asrc.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	if err := audit.reconcile(ctx, "start-up"); err != nil {
		t.Fatalf("audit: the probe is only logged: %v", err)
	}
	if err := audit.reconcile(ctx, "periodic reconciliation"); err != nil || aprobes != 1 || len(afc.got()) != 0 {
		t.Fatalf("audit: probed once, nothing fails closed: %d, %v, %v", aprobes, err, afc.got())
	}
}

// TestFirewallStartupSweep: once, after the probe and before the firewall
// is healthy, every policed uid's flows not kept are swept: a uid with a
// chain keeps its pins and the local listeners and DNS, any other policed
// uid only the latter. A failure keeps the firewall unhealthy and fails
// every uid closed until the watchdog's render sweeps successfully; audit
// skips it.
func TestFirewallStartupSweep(t *testing.T) {
	saved := firewallTeardownBackoff
	firewallTeardownBackoff = []time.Duration{0, 0}
	t.Cleanup(func() { firewallTeardownBackoff = saved })
	ctx := context.Background()
	fw, _, src, fc := testFirewall(t, true)
	var order []string
	fw.o.Probe = func() error { order = append(order, "probe"); return nil }
	var sweepErr error
	var got egressfw.Sweep
	fw.o.Sweep = func(s egressfw.Sweep) error {
		order = append(order, "sweep")
		if fw.healthy {
			t.Error("the sweep must run before the firewall is healthy")
		}
		got = s
		return sweepErr
	}
	src.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.10"))
	sweepErr = errors.New("ctnetlink: simulated failure")
	if err := fw.reconcile(ctx, "start-up"); err == nil || !strings.Contains(err.Error(), "sweep") {
		t.Fatalf("start-up with a failing sweep: %v", err)
	}
	if strings.Join(order, " ") != "probe sweep sweep sweep" {
		t.Fatalf("probe once, then the sweep with two retries: %q", order)
	}
	if fw.spawnAllowed(20001) == nil || len(fc.got()) != 2 {
		t.Fatalf("a failed sweep: no spawn, every uid fails closed: %v", fc.got())
	}
	sweepErr = nil
	if _, err := fw.check(ctx); err != nil {
		t.Fatal(err)
	}
	if fw.spawnAllowed(20001) != nil {
		t.Fatal("the watchdog's render swept and recovered")
	}
	keeps := func(uid uint32, dst string, proto uint8, port uint16) bool {
		a := netip.MustParseAddr(dst)
		for _, k := range got.Keep(uid) {
			if k.Prefix.Contains(a) && (k.Port == 0 || k.Port == port && (k.Proto == egressfw.ProtoAny ||
				k.Proto == egressfw.ProtoTCP && proto == 6 || k.Proto == egressfw.ProtoUDP && proto == 17)) {
				return true
			}
		}
		return false
	}
	for _, c := range []struct {
		uid   uint32
		dst   string
		proto uint8
		port  uint16
		want  bool
	}{
		{20001, "203.0.113.10", 6, 443, true}, // its pin
		{20001, "127.0.0.1", 6, 8788, true},   // the proxy
		{20001, "127.0.0.11", 17, 53, true},   // the resolver
		{20001, "203.0.113.11", 6, 443, false},
		{20002, "203.0.113.10", 6, 443, false}, // no chain: not A's pin
		{20002, "127.0.0.1", 6, 8788, true},
		{10001, "127.0.0.11", 6, 53, true},
	} {
		if k := keeps(c.uid, c.dst, c.proto, c.port); k != c.want {
			t.Errorf("keep uid %d -> %s:%d: %v, want %v", c.uid, c.dst, c.port, k, c.want)
		}
	}
	if !got.Policed(20002) || !got.Policed(10001) || got.Policed(0) {
		t.Fatal("the sweep's policed set is the ruleset's")
	}
	n := len(order)
	if err := fw.reconcile(ctx, "periodic reconciliation"); err != nil || len(order) != n {
		t.Fatalf("the sweep runs once: %q, %v", order[n:], err)
	}

	audit, _, asrc, _ := testFirewall(t, false)
	audit.o.Sweep = func(egressfw.Sweep) error { t.Error("audit must not sweep"); return nil }
	asrc.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	if err := audit.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
}

// TestFirewallTeardownUnsupported: a kernel without SOCK_DESTROY at run
// time fails the uid closed in `on`, without retries.
func TestFirewallTeardownUnsupported(t *testing.T) {
	ctx := context.Background()
	fw, _, src, fc := testFirewall(t, true)
	tries := 0
	fw.o.Teardown = func(context.Context, uint32, []egressfw.Allow, []egressfw.Allow) error {
		tries++
		return egressfw.ErrDestroyUnsupported
	}
	src.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.10", "203.0.113.11"))
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.11"))
	fw.refreshScope(ctx, fwTaskA, "pin revoked")
	if tries != 1 {
		t.Fatalf("an unsupported kernel is not retried: %d tries", tries)
	}
	if got := fc.got(); len(got) != 1 || got[0] != 20001 || fw.spawnAllowed(20001) == nil {
		t.Fatalf("fail closed: %v", got)
	}
}

func TestFirewallFailedUpdates(t *testing.T) {
	ctx := context.Background()
	fw, k, src, fc := testFirewall(t, true)
	src.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.10"))
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	// A widening update that fails: the old set stays, nothing fails closed.
	k.fail = func(s string) bool { return strings.Contains(s, "flush set inet artex_egress t20001_any4") }
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.10", "203.0.113.11"))
	fw.refreshScope(ctx, fwTaskA, "pin approved")
	if len(fc.got()) != 0 || fw.spawnAllowed(20001) != nil {
		t.Fatal("a failed approval must leave the uid running on its old set")
	}
	if got := fw.tasks[20001].Allow; len(got) != 1 {
		t.Fatalf("applied state: %v", got)
	}
	// A narrowing update that fails falls back to removing the chain.
	src.set(fwTaskA)
	fw.refreshScope(ctx, fwTaskA, "pin revoked")
	if _, ok := fw.tasks[20001]; ok {
		t.Fatal("the uid must be closed (chain removed)")
	}
	if !strings.Contains(k.last(), "delete chain inet artex_egress t20001") {
		t.Fatalf("fallback:\n%s", k.last())
	}
	if len(fc.got()) != 0 {
		t.Fatal("a successful fallback is not a fail-closed")
	}
	// Reconciled: chain back. Then update and remove both fail: fail closed.
	k.fail = nil
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.10"))
	if err := fw.reconcile(ctx, "watchdog"); err != nil {
		t.Fatal(err)
	}
	k.fail = func(string) bool { return true }
	src.set(fwTaskA)
	fw.refreshScope(ctx, fwTaskA, "pin revoked")
	if got := fc.got(); len(got) != 1 || got[0] != 20001 {
		t.Fatalf("fail closed: %v", got)
	}
	if err := fw.spawnAllowed(20001); err == nil || !strings.Contains(err.Error(), "failed closed") {
		t.Fatalf("spawn of a failed-closed uid: %v", err)
	}
	if fw.spawnAllowed(10001) != nil {
		t.Fatal("other uids keep running")
	}
	// The next successful reconciliation lets it run again.
	k.fail = nil
	if _, err := fw.check(ctx); err != nil {
		t.Fatal(err)
	}
	if err := fw.spawnAllowed(20001); err != nil {
		t.Fatal(err)
	}
}

func TestFirewallEnsureFailureRefusesInOnOnly(t *testing.T) {
	ctx := context.Background()
	for _, enforce := range []bool{true, false} {
		fw, k, _, _ := testFirewall(t, enforce)
		if err := fw.reconcile(ctx, "start-up"); err != nil {
			t.Fatal(err)
		}
		k.fail = func(string) bool { return true }
		err := fw.ensureScope(ctx, fwTaskA, 20001)
		if enforce && err == nil {
			t.Fatal("on: a uid whose chain cannot be installed must not start")
		}
		if !enforce && err != nil {
			t.Fatalf("audit refuses nothing: %v", err)
		}
	}
}

func TestFirewallStartFailure(t *testing.T) {
	ctx := context.Background()
	fw, k, _, _ := testFirewall(t, true)
	k.fail = func(string) bool { return true }
	if err := fw.reconcile(ctx, "start-up"); err == nil {
		t.Fatal("expected a failure")
	}
	if fw.spawnAllowed(20001) == nil || fw.spawnAllowed(10001) == nil {
		t.Fatal("on: no agent process before the table is installed")
	}
	if err := fw.ensureScope(ctx, fwTaskA, 20001); err == nil {
		t.Fatal("on: no admission before the table is installed")
	}
	audit, ka, _, _ := testFirewall(t, false)
	ka.fail = func(string) bool { return true }
	_ = audit.reconcile(ctx, "start-up")
	if audit.spawnAllowed(20001) != nil {
		t.Fatal("audit refuses nothing")
	}
}

func TestFirewallAuditRendersLogOnly(t *testing.T) {
	ctx := context.Background()
	fw, k, _, _ := testFirewall(t, false)
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	rs := k.last()
	if !strings.Contains(rs, `log prefix "artex-egress policed "`) || strings.Contains(rs, "counter reject") {
		t.Fatalf("audit must log and accept:\n%s", rs)
	}
}

func TestFirewallWatchdog(t *testing.T) {
	ctx := context.Background()
	fw, k, src, fc := testFirewall(t, true)
	src.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	if d, err := fw.check(ctx); len(d) != 0 || err != nil {
		t.Fatalf("clean check: %v %v", d, err)
	}
	// Deleted externally: rendered again.
	k.absent = true
	n := k.count()
	d, err := fw.check(ctx)
	if err != nil || len(d) == 0 || !strings.Contains(d[0], "table missing") || k.count() != n+1 {
		t.Fatalf("drift %v err %v", d, err)
	}
	if fw.spawnAllowed(20001) != nil || len(fc.got()) != 0 {
		t.Fatal("re-applied: nothing fails closed")
	}
	// Deleted and cannot be re-applied: every policed uid fails closed.
	k.absent = true
	k.fail = func(string) bool { return true }
	if _, err := fw.check(ctx); err == nil {
		t.Fatal("expected the re-apply to fail")
	}
	got := fc.got()
	if len(got) != 2 {
		t.Fatalf("failed closed: %v (want 20001 and 10001)", got)
	}
	if fw.spawnAllowed(20001) == nil || fw.spawnAllowed(10001) == nil || fw.spawnAllowed(20009) == nil {
		t.Fatal("no process may start")
	}
	// Restored.
	k.fail = nil
	if _, err := fw.check(ctx); err != nil {
		t.Fatal(err)
	}
	if fw.spawnAllowed(20001) != nil {
		t.Fatal("restored")
	}
}

func TestFirewallLocalRefresh(t *testing.T) {
	ctx := context.Background()
	fw, k, _, _ := testFirewall(t, true)
	extra := []netip.AddrPort{}
	fw.o.Locals = func() (tcp, udp []netip.AddrPort) {
		return append([]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:8788")}, extra...), nil
	}
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	n := k.count()
	if err := fw.refreshLocal(ctx); err != nil || k.count() != n {
		t.Fatal("unchanged listeners must not render")
	}
	extra = append(extra, netip.MustParseAddrPort("127.0.0.1:41873"))
	if err := fw.refreshLocal(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(k.last(), "add element inet artex_egress local_tcp4 { 127.0.0.1 . 8788, 127.0.0.1 . 41873 }") {
		t.Fatalf("local refresh:\n%s", k.last())
	}
	if d, _ := fw.check(ctx); len(d) != 0 {
		t.Fatalf("drift %v", d)
	}
}

func TestLoopbackListenAddrs(t *testing.T) {
	for in, want := range map[string]string{
		":8788":           "127.0.0.1:8788",
		"0.0.0.0:1080":    "127.0.0.1:1080",
		"[::]:8788":       "127.0.0.1:8788 [::1]:8788",
		"127.0.0.1:41873": "127.0.0.1:41873",
		"[::1]:9":         "[::1]:9",
	} {
		aps, err := loopbackListenAddrs(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		var got []string
		for _, a := range aps {
			got = append(got, a.String())
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: got %q want %q", in, got, want)
		}
	}
	for _, bad := range []string{"172.18.0.2:8788", "127.0.0.1:0", "nonsense"} {
		if _, err := loopbackListenAddrs(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
	if got := proxyListenHost("http://artex:secret@127.0.0.1:8788"); got != "127.0.0.1:8788" {
		t.Fatalf("proxyListenHost: %q", got)
	}
}

func TestDSNHostsAndResolvConf(t *testing.T) {
	for dsn, want := range map[string]string{
		"postgres://u:p@postgres:5432/artex?sslmode=disable": "postgres",
		"postgres://u@[fd00::5]:5432/db":                     "fd00::5",
		"host=db1,db2 port=5432 user=artex":                  "db1 db2",
		"host=/var/run/postgresql user=artex":                "",
	} {
		if got := strings.Join(dsnHosts(dsn), " "); got != want {
			t.Errorf("%s: got %q want %q", dsn, got, want)
		}
	}
	p := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(p, []byte("# docker\nnameserver 127.0.0.11\nsearch x\nnameserver fe80::1%eth0\nnameserver 2001:db8::53\noptions ndots:0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range resolvConfServers(p) {
		got = append(got, a.String())
	}
	if strings.Join(got, " ") != "127.0.0.11:53 [2001:db8::53]:53" {
		t.Fatalf("resolvers %q", got)
	}
}

// The Manager hooks do nothing without a firewall (flag off, shared layout).
func TestFirewallHooksInertWithoutFirewall(t *testing.T) {
	m := &Manager{}
	if err := m.firewallSpawnCheck(20001); err != nil {
		t.Fatal(err)
	}
	if err := m.firewallEnsure(context.Background(), fwTaskA, 20001); err != nil {
		t.Fatal(err)
	}
	if err := m.firewallRemove(context.Background(), 20001); err != nil {
		t.Fatal(err)
	}
	m.firewallRefresh(fwTaskA, "x")
	m.firewallRefreshAll("x")
	m.firewallLocalListener("127.0.0.1:1")()
}

// The Manager hooks reach the firewall: a spawn of a uid that failed closed
// is refused through TaskIdentity's check, the CDP listener is opened and
// closed again.
func TestFirewallManagerHooks(t *testing.T) {
	ctx := context.Background()
	fw, k, src, _ := testFirewall(t, true)
	m := &Manager{firewall: fw}
	fw.o.Locals = m.firewallLocals
	src.active = []firewallScope{{UID: 20001, Scope: fwTaskA}}
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	remove := m.firewallLocalListener("127.0.0.1:41873")
	if !strings.Contains(k.last(), "127.0.0.1 . 41873") {
		t.Fatalf("CDP port not opened:\n%s", k.last())
	}
	remove()
	remove()
	if strings.Contains(k.last(), "41873") || !strings.Contains(k.last(), "flush set inet artex_egress local_tcp4") {
		t.Fatalf("CDP port not closed:\n%s", k.last())
	}
	src.set(fwTaskA, pin("a.example", 0, "203.0.113.10"))
	m.firewallRefresh(fwTaskA, "pin approved")
	if !strings.Contains(k.last(), "203.0.113.10") {
		t.Fatal("refresh hook")
	}
	if err := m.firewallRemove(ctx, 20001); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(k.last(), "delete element inet artex_egress dispatch { 20001 }") {
		t.Fatalf("remove:\n%s", k.last())
	}
}

func sortedU32(l []uint32) []uint32 {
	out := append([]uint32(nil), l...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
