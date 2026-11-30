package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egressfw"
)

// Per-uid egress firewall (design 5.4-5.6, 5.10; phase P3a): the server's
// side of egressfw. With the per-task layout and ARTEX_TASK_ISOLATION=audit or
// on, the server installs one nft table in the container's network namespace
// at start-up, before any agent process, and keeps it in step with the
// executor uids and their pins:
//
//   - start-up and reconciliation: a full Render of every active uid
//     (reconcile), one atomic transaction;
//   - uid allocated (EnsureTaskIdentity): the uid's chain and sets
//     (RenderTaskUpdate) before its first process;
//   - pin approved, superseded or revoked, block rule or global egress proxy
//     changed: the scope's sets rendered again from its full current pin list
//     (never a delta), one transaction per uid, before the connection
//     registry closes what the change revokes (design 5.7.1 ordering);
//   - uid released (draining): its chain removed (RenderTaskRemove);
//   - local listeners (recording proxy, SOCKS5, transparent, CDP proxy):
//     RenderLocal when one appears or goes;
//   - SOCKS5 UDP relay sockets: each association's relay port bound to its
//     owner's uid (RenderRelays) before the ASSOCIATE reply, removed when it
//     closes and when the uid is closed (openRelay, firewallRelayGuard).
//
// Every transaction also writes the table's generation marker, which the
// watchdog compares, with the table's structure, against what was applied.
//
// Sets (D3): the firewall holds the approved addresses of active pins only.
// Name-only pins (and every pin while the global egress proxy is set, which
// chooses the address itself) add nothing: their targets are reached through
// the proxies only. Nothing is resolved again (no CDN re-resolution into the
// firewall). An address an asset block rule matches, or that overlaps the
// deny set (loopback, link-local, the container's own addresses and
// networks, the database host), is left out. D4: unlisted direct traffic is
// rejected.
//
// Fail closed (design 5.10). `on` enforces; `audit` renders the log-only
// ruleset (egressfw.Config.Audit) and never refuses anything here.
//
//   - Start-up render fails: in `on` every agent process start is refused
//     (spawnAllowed) until a render succeeds; the watchdog retries.
//   - uid install fails: in `on` the scope's admission fails (the task does not
//     start); its uid has no chain, which is closed (proxies and DNS only).
//   - Update widening a set (an approval) fails: the old, stricter set stays;
//     the reconciliation retries.
//   - Update narrowing a set (a revocation) fails: the uid's chain is removed
//     instead (closed); if that fails too the uid fails closed: its processes
//     are reaped, its proxied flows revoked and every new process refused until
//     a reconciliation succeeds.
//   - Release removal fails: the release quarantines the uid (after the reap).
//   - Watchdog (every 10 s): the table missing or differing from the last
//     applied generation is rendered again from the database; if that fails,
//     every policed uid fails closed as above.
//
// Seams: DNS goes to the stub when firewallOptions.DNSStub is set (P3b,
// taskdns.go), else to the resolvers of /etc/resolv.conf on port 53 before
// any NAT (audit, or ARTEX_TASK_DNS=resolvers). Direct flows
// to a revoked address are rejected from the next packet;
// firewallOptions.Teardown (P3c: conntrack by mark, SOCK_DESTROY) runs
// after every narrowing update, removal and narrowing full render, in
// `on`; a teardown that still fails after its retries fails the uid closed
// (a release: its network step fails).

const (
	firewallTable          = "artex_egress"
	firewallLogPrefix      = "artex-egress "
	firewallWatchdogPeriod = 10 * time.Second
	firewallReconcileEvery = 5 * time.Minute
	firewallOpTimeout      = 30 * time.Second
)

// firewallScope is an active executor uid and its scope.
type firewallScope struct {
	UID   uint32
	Scope pgdb.TargetScopeRef
}

// firewallSource is what the firewall reads; the database in production.
type firewallSource struct {
	// active lists the active uids (none whose release runs).
	active func(ctx context.Context) ([]firewallScope, error)
	// pins returns every pin of the scope (any state).
	pins func(ctx context.Context, scope pgdb.TargetScopeRef) ([]*pgdb.TargetPin, error)
	// blockRules returns the asset block rules that apply to the scope.
	blockRules func(ctx context.Context, scope pgdb.TargetScopeRef) ([]pgdb.AssetInterceptRule, error)
	// nameOnly reports that every pin is name-only (the global egress proxy
	// is set). nil: false.
	nameOnly func() bool
}

// firewallBackend runs nft. Tests replace it.
type firewallBackend struct {
	apply   func(ctx context.Context, script string) error
	inspect func(ctx context.Context, table string) (egressfw.State, error)
}

func nftBackend() firewallBackend {
	return firewallBackend{
		apply:   func(ctx context.Context, script string) error { return egressfw.Apply(ctx, script, false) },
		inspect: egressfw.Inspect,
	}
}

// directTeardown ends the direct flows of uid to removed destinations that
// keep (the uid's current allow list) no longer covers (P3c: SOCK_DESTROY
// of its sockets, its conntrack entries by mark).
type directTeardown func(ctx context.Context, uid uint32, removed, keep []egressfw.Allow) error

// Teardown retries (design 5.10: retry, then fail closed).
var firewallTeardownBackoff = []time.Duration{50 * time.Millisecond, 250 * time.Millisecond}

// firewallOptions configure a taskFirewall.
type firewallOptions struct {
	// Enforce: ARTEX_TASK_ISOLATION=on. false: audit (log-only ruleset).
	Enforce bool
	// Policed are the uid ranges under the policy: the task range and the
	// untasked executor.
	Policed []egressfw.UIDRange
	// Untasked is the untasked executor uid (policed, no chain), 0 if none.
	Untasked uint32
	// Locals returns the loopback listeners every policed uid may reach.
	Locals func() (tcp, udp []netip.AddrPort)
	// Resolvers are the DNS servers accepted on port 53 (today's behaviour:
	// /etc/resolv.conf).
	Resolvers []netip.AddrPort
	// DNSStub, when valid, renders the redirect mode to the ARTEX DNS stub
	// instead (P3b, server/taskdns.go): every port-53 packet of a policed
	// uid is translated to it. DNSStub6 is the stub's IPv6 address; invalid,
	// IPv6 port 53 is refused.
	DNSStub  netip.AddrPort
	DNSStub6 netip.AddrPort
	// DNSRate and DNSBurst are the kernel's per-uid cap on packets to the
	// stub (egressfw.DNS.Rate, .Burst; 0: the defaults, 500/s burst 1000).
	DNSRate  uint32
	DNSBurst uint32
	// DNSReady, when set, reports whether the stub serves; in `on` no agent
	// process starts while it does not (design 5.10).
	DNSReady func() error
	// Deny is added to egressfw.BuiltinDeny.
	Deny     []netip.Prefix
	Source   firewallSource
	Backend  firewallBackend
	Teardown directTeardown
	// Probe checks that the direct-flow teardown works here
	// (egressfw.ProbeTeardown). It runs after the first render that
	// succeeds, before the firewall is healthy; in `on` a failure keeps it
	// unhealthy (no agent process starts) and is tried again by the
	// watchdog. nil: no probe.
	Probe func() error
	// Sweep ends, once, after the probe and before the firewall is
	// healthy, every direct flow of a policed uid that the current
	// configuration does not keep (start-up: nothing tells what an earlier
	// server process allowed). In `on` a failure is handled like a failed
	// probe; audit only logs. nil: no sweep.
	Sweep func(egressfw.Sweep) error
	// LiveUIDs lists the policed uids that run a live process, active in
	// the database or not (production: /proc). When every uid fails closed,
	// these are reaped too: a process of a released uid that outlived its
	// release would otherwise keep its sockets. nil: none.
	LiveUIDs func(policed func(uint32) bool) ([]uint32, error)
	// FailClosed stops what a uid runs when the firewall cannot confine it:
	// reap its processes, revoke its proxied flows. scope is nil for the
	// untasked executor.
	FailClosed func(uid uint32, scope *pgdb.TargetScopeRef, why string)
}

// taskFirewall keeps the nft table in step with the executor uids.
type taskFirewall struct {
	o firewallOptions

	// mu serializes every nft transaction and guards the state below, which
	// is what was last applied to the kernel.
	mu    sync.Mutex
	cfg   egressfw.Config
	gen   uint32
	tasks map[uint32]egressfw.Task
	scope map[uint32]pgdb.TargetScopeRef
	// healthy: the last full render succeeded and the watchdog found the
	// table as applied.
	healthy bool
	// dirty: a transaction failed; the next watchdog tick reconciles.
	dirty bool
	// failed holds the uids that failed closed, with the reason: no process
	// of theirs may start until a reconciliation succeeds.
	failed  map[uint32]string
	lastErr string
	kick    chan struct{}
	// relays are the live SOCKS5 UDP relay sockets and their owners: every
	// render (full or RenderRelays) writes all of them.
	relays   map[netip.AddrPort]firewallRelay
	relaySeq uint64
	// deferred are failures found under fw.mu by a full render (a teardown
	// that failed), handled by its caller once fw.mu is released.
	deferred []firewallFailure
	// probed: Probe has passed (or failed in audit, where it is only logged).
	probed bool
	// swept: the start-up sweep has run (or was skipped in audit).
	swept bool
}

// firewallRelay is one relay binding; id tells a later association that got
// the same port back from the one being released.
type firewallRelay struct {
	uid uint32
	id  uint64
}

func newTaskFirewall(o firewallOptions) *taskFirewall {
	fw := &taskFirewall{o: o, tasks: map[uint32]egressfw.Task{}, scope: map[uint32]pgdb.TargetScopeRef{},
		failed: map[uint32]string{}, kick: make(chan struct{}, 1), relays: map[netip.AddrPort]firewallRelay{}}
	fw.cfg = fw.baseConfig()
	return fw
}

// baseConfig is the ruleset configuration with the current local listeners.
func (fw *taskFirewall) baseConfig() egressfw.Config {
	c := egressfw.Config{
		Table:     firewallTable,
		Policed:   append([]egressfw.UIDRange(nil), fw.o.Policed...),
		Deny:      append([]netip.Prefix(nil), fw.o.Deny...),
		LogPrefix: firewallLogPrefix,
		Audit:     !fw.o.Enforce,
		DNS:       egressfw.DNS{Mode: egressfw.DNSResolvers, Resolvers: fw.o.Resolvers},
	}
	if fw.o.DNSStub.IsValid() {
		c.DNS = egressfw.DNS{Mode: egressfw.DNSRedirect, Stub4: fw.o.DNSStub, Stub6: fw.o.DNSStub6,
			Rate: fw.o.DNSRate, Burst: fw.o.DNSBurst}
	}
	if fw.o.Locals != nil {
		c.LocalTCP, c.LocalUDP = fw.o.Locals()
	}
	c.RelayUDP = relayList(fw.relays)
	return c
}

func relayList(m map[netip.AddrPort]firewallRelay) []egressfw.Relay {
	out := make([]egressfw.Relay, 0, len(m))
	for ap, r := range m {
		out = append(out, egressfw.Relay{Addr: ap, UID: r.uid})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr.Compare(out[j].Addr) < 0 })
	return out
}

func (fw *taskFirewall) mode() string {
	if fw.o.Enforce {
		return "on"
	}
	return "audit"
}

// apply runs script and the generation bump as one transaction. fw.mu held.
func (fw *taskFirewall) applyLocked(ctx context.Context, cfg egressfw.Config, script string) error {
	g, err := egressfw.RenderGeneration(cfg, fw.gen+1)
	if err != nil {
		return err
	}
	if err := fw.o.Backend.apply(ctx, script+g); err != nil {
		fw.dirty, fw.lastErr = true, err.Error()
		fw.wake()
		return err
	}
	fw.gen++
	return nil
}

func (fw *taskFirewall) wake() {
	select {
	case fw.kick <- struct{}{}:
	default:
	}
}

// allowFor computes the allow list of scope from its active pins. A read
// error fails closed (an empty list) and is returned.
func (fw *taskFirewall) allowFor(ctx context.Context, cfg egressfw.Config, uid uint32, scope pgdb.TargetScopeRef) ([]egressfw.Allow, error) {
	pins, err := fw.o.Source.pins(ctx, scope)
	if err != nil {
		return nil, fmt.Errorf("read the pins of %s: %w", scopeLabel(scope), err)
	}
	var rules []pgdb.AssetInterceptRule
	if fw.o.Source.blockRules != nil {
		if rules, err = fw.o.Source.blockRules(ctx, scope); err != nil {
			return nil, fmt.Errorf("read the asset rules of %s: %w", scopeLabel(scope), err)
		}
	}
	nameOnly := fw.o.Source.nameOnly != nil && fw.o.Source.nameOnly()
	allow, dropped := pinAllows(cfg, pins, rules, nameOnly)
	for _, d := range dropped {
		log.Printf("[isolation/firewall] uid %d (%s): %s", uid, scopeLabel(scope), d)
	}
	return allow, nil
}

// pinAllows turns the active pins of a scope into direct allow entries (D3):
// the approved addresses of each pin that compares addresses, on the pin's
// port (TCP and UDP) or every port. Name-only pins, and every pin when
// nameOnlyAll, add nothing. Entries an asset block rule matches anywhere in
// their range, or that the ruleset would refuse (overlapping the deny set),
// are left out whole and listed in dropped.
func pinAllows(cfg egressfw.Config, pins []*pgdb.TargetPin, rules []pgdb.AssetInterceptRule, nameOnlyAll bool) (allow []egressfw.Allow, dropped []string) {
	if nameOnlyAll {
		return nil, nil
	}
	for _, p := range pins {
		if p == nil || p.Status != pgdb.TargetPinActive || p.NameOnlyEffective {
			continue
		}
		if p.Port < 0 || p.Port > 65535 {
			dropped = append(dropped, fmt.Sprintf("pin %s: port out of range, left out", pgdb.TargetKey(p.Host, p.Port)))
			continue
		}
		key := pgdb.TargetKey(p.Host, p.Port)
		var domains []string
		if _, err := netip.ParseAddr(p.Host); err != nil {
			if _, err := netip.ParsePrefix(p.Host); err != nil {
				domains = []string{p.Host}
			}
		}
		if len(domains) > 0 {
			if r, _, hit := pgdb.MatchAssetInterceptRules(rules, domains, nil, nil); hit {
				dropped = append(dropped, fmt.Sprintf("pin %s: blocked by an asset rule (%s), left out", key, r.Reason()))
				continue
			}
		}
		for _, raw := range p.PinnedIPs {
			pfx, ok := parsePinnedAddr(raw)
			if !ok {
				dropped = append(dropped, fmt.Sprintf("pin %s: address %q is not an IP or a network, left out", key, raw))
				continue
			}
			// The whole entry is left out when a rule matches its spelling or
			// any address of its range: a block rule inside a pinned network
			// takes the network out (conservative; no range subtraction).
			r, hit := pgdb.AssetInterceptRule{}, false
			if r, _, hit = pgdb.MatchAssetInterceptRules(rules, nil, []string{raw}, nil); !hit {
				r, _, hit = pgdb.MatchAssetInterceptRulesPrefix(rules, pfx)
			}
			if hit {
				dropped = append(dropped, fmt.Sprintf("pin %s: %s blocked by an asset rule (%s), left out", key, raw, r.Reason()))
				continue
			}
			a := egressfw.Allow{Prefix: pfx, Port: uint16(p.Port)}
			if err := cfg.CheckAllow(a); err != nil {
				dropped = append(dropped, fmt.Sprintf("pin %s: %v, left out", key, err))
				continue
			}
			allow = append(allow, a)
		}
	}
	sortAllows(allow)
	return allow, dropped
}

func parsePinnedAddr(raw string) (netip.Prefix, bool) {
	raw = strings.TrimSpace(raw)
	if a, err := netip.ParseAddr(raw); err == nil {
		if a.Zone() != "" {
			return netip.Prefix{}, false
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	if p, err := netip.ParsePrefix(raw); err == nil {
		if p.Addr().Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				return netip.Prefix{}, false
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
		}
		return p.Masked(), true
	}
	return netip.Prefix{}, false
}

func allowKey(a egressfw.Allow) string {
	return fmt.Sprintf("%s|%d|%d", a.Prefix.Masked(), a.Proto, a.Port)
}

func sortAllows(l []egressfw.Allow) {
	sort.Slice(l, func(i, j int) bool { return allowKey(l[i]) < allowKey(l[j]) })
}

// removedAllows returns the entries of old that next lacks.
func removedAllows(old, next []egressfw.Allow) []egressfw.Allow {
	have := map[string]bool{}
	for _, a := range next {
		have[allowKey(a)] = true
	}
	var out []egressfw.Allow
	for _, a := range old {
		if !have[allowKey(a)] {
			out = append(out, a)
		}
	}
	return out
}

func sameAllows(a, b []egressfw.Allow) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if allowKey(a[i]) != allowKey(b[i]) {
			return false
		}
	}
	return true
}

// reconcile renders the whole table from the source: every active uid with
// its current pins, the local listeners, the generation. On success the
// firewall is healthy and every uid that failed closed may run again.
func (fw *taskFirewall) reconcile(ctx context.Context, why string) error {
	fw.mu.Lock()
	err := fw.reconcileLocked(ctx, why)
	fails := fw.takeDeferredLocked()
	fw.mu.Unlock()
	fw.failClosed(fails)
	return err
}

func (fw *taskFirewall) takeDeferredLocked() []firewallFailure {
	f := fw.deferred
	fw.deferred = nil
	return f
}

func (fw *taskFirewall) reconcileLocked(ctx context.Context, why string) error {
	cfg := fw.baseConfig()
	active, err := fw.o.Source.active(ctx)
	if err != nil {
		fw.healthy, fw.dirty, fw.lastErr = false, true, err.Error()
		return fmt.Errorf("firewall (%s): list the active executor uids: %w", why, err)
	}
	tasks := make([]egressfw.Task, 0, len(active))
	scopes := map[uint32]pgdb.TargetScopeRef{}
	for _, a := range active {
		if !cfg.PolicesUID(a.UID) {
			log.Printf("[isolation/firewall] uid %d (%s) is outside the policed ranges; not rendered", a.UID, scopeLabel(a.Scope))
			continue
		}
		allow, err := fw.allowFor(ctx, cfg, a.UID, a.Scope)
		if err != nil {
			// Closed for that uid (no element) rather than no table at all.
			log.Printf("[isolation/firewall] %v; uid %d gets no direct destination", err, a.UID)
		}
		tasks = append(tasks, egressfw.Task{UID: a.UID, Allow: allow})
		scopes[a.UID] = a.Scope
	}
	script, err := egressfw.Render(cfg, tasks)
	if err != nil {
		fw.healthy, fw.dirty, fw.lastErr = false, true, err.Error()
		return fmt.Errorf("firewall (%s): render: %w", why, err)
	}
	if err := fw.applyLocked(ctx, cfg, script); err != nil {
		fw.healthy = false
		return fmt.Errorf("firewall (%s): apply the ruleset: %w", why, err)
	}
	fw.cfg = cfg
	prev, prevScope := fw.tasks, fw.scope
	fw.tasks = map[uint32]egressfw.Task{}
	for _, t := range tasks {
		fw.tasks[t.UID] = t
	}
	fw.scope = scopes
	if err := fw.startupGateLocked(ctx); err != nil {
		fw.healthy, fw.dirty, fw.lastErr = false, true, err.Error()
		fw.failAllLocked(err.Error())
		return fmt.Errorf("firewall (%s): %w", why, err)
	}
	fw.healthy, fw.dirty, fw.lastErr = true, false, ""
	if len(fw.failed) > 0 {
		log.Printf("[isolation/firewall] %d executor uid(s) that failed closed may run again", len(fw.failed))
		fw.failed = map[uint32]string{}
	}
	// A full render narrows too (an update that failed earlier, a uid no
	// longer active): end the direct flows it revoked.
	for uid, old := range prev {
		next := fw.tasks[uid]
		if err := fw.teardown(ctx, uid, removedAllows(old.Allow, next.Allow), next.Allow); err != nil {
			reason := fmt.Sprintf("direct flows revoked by the %s could not be ended: %v", why, err)
			fw.failed[uid] = reason
			var sp *pgdb.TargetScopeRef
			if sc, ok := prevScope[uid]; ok {
				sp = &sc
			}
			fw.deferred = append(fw.deferred, firewallFailure{uid: uid, scope: sp, why: reason})
		}
	}
	log.Printf("[isolation/firewall] table %s rendered (%s, mode %s): %d executor uid(s), generation %d", firewallTable, why, fw.mode(), len(tasks), fw.gen)
	return nil
}

// startupGateLocked runs, once, what must hold before the firewall is
// healthy after its first render: the teardown probe, then the start-up
// sweep. In `on` an error keeps the firewall unhealthy; in audit it is
// logged. fw.mu held.
func (fw *taskFirewall) startupGateLocked(ctx context.Context) error {
	if !fw.probed && fw.o.Probe != nil {
		if err := fw.o.Probe(); err != nil {
			if fw.o.Enforce {
				return fmt.Errorf("the direct-flow teardown does not work here: %w", err)
			}
			log.Printf("[isolation/firewall] audit: the direct-flow teardown does not work here (%v); `on` would refuse every agent process", err)
		} else {
			log.Printf("[isolation/firewall] direct-flow teardown available (ctnetlink, SOCK_DESTROY)")
		}
		fw.probed = true
	}
	if !fw.swept && fw.o.Sweep != nil {
		if !fw.o.Enforce {
			log.Printf("[isolation/firewall] audit: the start-up sweep of direct flows is skipped (audit confines nothing)")
			fw.swept = true
			return nil
		}
		if err := fw.sweepLocked(ctx); err != nil {
			return fmt.Errorf("the start-up sweep of direct flows failed: %w", err)
		}
		fw.swept = true
	}
	return nil
}

// sweepLocked ends every direct flow of a policed uid not kept by the
// rendered state ("universe minus the kept list"): a uid with a chain keeps
// its allow list, and every policed uid keeps what the ruleset lets it reach
// anyway (local listeners, DNS or the DNS stub, the SOCKS5 UDP relays).
// Retried like a teardown. fw.mu held.
func (fw *taskFirewall) sweepLocked(ctx context.Context) error {
	cfg := fw.cfg
	reach := cfg.Reachable()
	tasks := make(map[uint32][]egressfw.Allow, len(fw.tasks))
	for uid, t := range fw.tasks {
		tasks[uid] = append(append([]egressfw.Allow(nil), t.Allow...), reach...)
	}
	sw := egressfw.Sweep{
		Policed: cfg.PolicesUID,
		Keep: func(uid uint32) []egressfw.Allow {
			if k, ok := tasks[uid]; ok {
				return k
			}
			return reach
		},
	}
	var err error
	for i := 0; ; i++ {
		if err = fw.o.Sweep(sw); err == nil {
			return nil
		}
		log.Printf("[isolation/firewall] start-up sweep (try %d): %v", i+1, err)
		if i == len(firewallTeardownBackoff) || errors.Is(err, egressfw.ErrDestroyUnsupported) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(firewallTeardownBackoff[i]):
		}
	}
}

// failAllLocked fails closed (`on` only) every uid with a chain, the
// untasked executor, and every other policed uid that runs a live process
// (LiveUIDs: a released uid's process that outlived its release): processes
// reaped, proxied flows revoked (uids with a scope), spawns refused until a
// reconciliation succeeds. Handled once fw.mu is released (fw.deferred).
// fw.mu held.
func (fw *taskFirewall) failAllLocked(reason string) {
	if !fw.o.Enforce {
		return
	}
	listed := map[uint32]bool{}
	add := func(uid uint32, scope *pgdb.TargetScopeRef) {
		if listed[uid] {
			return
		}
		listed[uid] = true
		fw.failed[uid] = reason
		fw.deferred = append(fw.deferred, firewallFailure{uid: uid, scope: scope, why: reason})
	}
	for uid, sc := range fw.scope {
		sc := sc
		add(uid, &sc)
	}
	if u := fw.o.Untasked; u != 0 {
		add(u, nil)
	}
	if fw.o.LiveUIDs == nil {
		return
	}
	policed := fw.o.Policed
	live, err := fw.o.LiveUIDs(func(uid uint32) bool {
		for _, r := range policed {
			if uid >= r.First && uid <= r.Last {
				return true
			}
		}
		return false
	})
	if err != nil {
		// The uids found are reaped all the same; a process of an inactive
		// uid that could not be read is not. Spawns stay refused (the
		// firewall is unhealthy).
		log.Printf("[isolation/firewall] ALERT: list the policed uids with live processes (%d found): %v", len(live), err)
	}
	for _, uid := range live {
		add(uid, nil)
	}
}

// ensureScope installs uid's chain and sets when it has none (a fresh
// allocation, or a uid whose chain was removed). In `on`, an error means the
// scope's run must not start.
func (fw *taskFirewall) ensureScope(ctx context.Context, scope pgdb.TargetScopeRef, uid uint32) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if _, ok := fw.tasks[uid]; ok && fw.scope[uid] == scope {
		return nil
	}
	err := fw.installLocked(ctx, scope, uid)
	if err == nil {
		return nil
	}
	if !fw.o.Enforce {
		log.Printf("[isolation/firewall] audit: %v", err)
		return nil
	}
	return err
}

func (fw *taskFirewall) installLocked(ctx context.Context, scope pgdb.TargetScopeRef, uid uint32) error {
	if fw.o.Enforce && !fw.healthy {
		return fmt.Errorf("%s cannot start: the egress firewall is not installed (%s)", scopeLabel(scope), fw.lastErr)
	}
	if why, bad := fw.failed[uid]; bad && fw.o.Enforce {
		return fmt.Errorf("%s cannot start: executor uid %d failed closed (%s)", scopeLabel(scope), uid, why)
	}
	allow, err := fw.allowFor(ctx, fw.cfg, uid, scope)
	if err != nil {
		return fmt.Errorf("%s cannot start: %w", scopeLabel(scope), err)
	}
	t := egressfw.Task{UID: uid, Allow: allow}
	script, err := egressfw.RenderTaskUpdate(fw.cfg, t)
	if err != nil {
		return fmt.Errorf("%s cannot start: render the firewall chain of uid %d: %w", scopeLabel(scope), uid, err)
	}
	if err := fw.applyLocked(ctx, fw.cfg, script); err != nil {
		return fmt.Errorf("%s cannot start: install the firewall chain of uid %d: %w", scopeLabel(scope), uid, err)
	}
	fw.tasks[uid], fw.scope[uid] = t, scope
	log.Printf("[isolation/firewall] uid %d (%s): chain installed, %d direct destination(s)", uid, scopeLabel(scope), len(allow))
	return nil
}

// failure is a uid that must fail closed, collected under fw.mu and handled
// after it is released.
type firewallFailure struct {
	uid   uint32
	scope *pgdb.TargetScopeRef
	why   string
}

// refreshScope renders scope's sets again from its current pins, when its
// uid has a chain. Called after the change is stored, before the connection
// registry closes what it revokes.
func (fw *taskFirewall) refreshScope(ctx context.Context, scope pgdb.TargetScopeRef, why string) {
	fw.mu.Lock()
	var fails []firewallFailure
	for uid, s := range fw.scope {
		if s == scope {
			if f := fw.refreshLocked(ctx, uid, why); f != nil {
				fails = append(fails, *f)
			}
		}
	}
	fw.mu.Unlock()
	fw.failClosed(fails)
}

// refreshAll is refreshScope for every uid with a chain (a global block rule
// or the global egress proxy changed).
func (fw *taskFirewall) refreshAll(ctx context.Context, why string) {
	fw.mu.Lock()
	uids := make([]uint32, 0, len(fw.tasks))
	for uid := range fw.tasks {
		uids = append(uids, uid)
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	var fails []firewallFailure
	for _, uid := range uids {
		if f := fw.refreshLocked(ctx, uid, why); f != nil {
			fails = append(fails, *f)
		}
	}
	fw.mu.Unlock()
	fw.failClosed(fails)
}

func (fw *taskFirewall) refreshLocked(ctx context.Context, uid uint32, why string) *firewallFailure {
	old, ok := fw.tasks[uid]
	if !ok {
		return nil
	}
	scope := fw.scope[uid]
	allow, rerr := fw.allowFor(ctx, fw.cfg, uid, scope)
	if rerr != nil {
		// Unreadable pins: the uid's chain is rendered empty (closed).
		log.Printf("[isolation/firewall] %v; uid %d closed until the next reconciliation", rerr, uid)
		allow = nil
		fw.dirty = true
		fw.wake()
	}
	if sameAllows(old.Allow, allow) {
		return nil
	}
	removed := removedAllows(old.Allow, allow)
	t := egressfw.Task{UID: uid, Allow: allow}
	script, err := egressfw.RenderTaskUpdate(fw.cfg, t)
	if err == nil {
		err = fw.applyLocked(ctx, fw.cfg, script)
	}
	if err == nil {
		fw.tasks[uid] = t
		log.Printf("[isolation/firewall] uid %d (%s): sets updated (%s): %d direct destination(s), %d removed", uid, scopeLabel(scope), why, len(allow), len(removed))
		if terr := fw.teardown(ctx, uid, removed, allow); terr != nil {
			return fw.teardownFailedLocked(uid, scope, why, terr)
		}
		return nil
	}
	if len(removed) == 0 {
		// An approval that could not be applied: the old, stricter set stays.
		log.Printf("[isolation/firewall] uid %d (%s): update (%s) failed, the previous set stays until the reconciliation: %v", uid, scopeLabel(scope), why, err)
		return nil
	}
	// A revocation that could not be applied: close the uid instead.
	log.Printf("[isolation/firewall] uid %d (%s): narrowing update (%s) failed: %v; removing its chain", uid, scopeLabel(scope), why, err)
	if rerr := fw.removeLocked(ctx, uid); rerr == nil {
		if terr := fw.teardown(ctx, uid, old.Allow, nil); terr != nil {
			return fw.teardownFailedLocked(uid, scope, why, terr)
		}
		return nil
	} else {
		err = errors.Join(err, rerr)
	}
	reason := fmt.Sprintf("revocation (%s) could not be applied: %v", why, err)
	fw.failed[uid] = reason
	s := scope
	return &firewallFailure{uid: uid, scope: &s, why: reason}
}

// teardownFailedLocked fails uid closed when the direct flows a revocation
// removed could not be ended (design 5.10: its processes are reaped, its
// proxied flows revoked, no new process until a reconciliation).
func (fw *taskFirewall) teardownFailedLocked(uid uint32, scope pgdb.TargetScopeRef, why string, err error) *firewallFailure {
	reason := fmt.Sprintf("direct flows revoked by %s could not be ended: %v", why, err)
	fw.failed[uid] = reason
	return &firewallFailure{uid: uid, scope: &scope, why: reason}
}

// removeLocked removes uid's chain and sets, and in the same transaction
// the SOCKS5 UDP relay bindings it owns (a closed uid keeps no relay port).
// fw.mu held.
func (fw *taskFirewall) removeLocked(ctx context.Context, uid uint32) error {
	cfg := fw.cfg
	relays := map[netip.AddrPort]firewallRelay{}
	for ap, r := range fw.relays {
		if r.uid != uid {
			relays[ap] = r
		}
	}
	cfg.RelayUDP = relayList(relays)
	script, err := egressfw.RenderTaskRemove(cfg, uid)
	if err != nil {
		return err
	}
	if len(relays) != len(fw.relays) {
		rs, err := egressfw.RenderRelays(cfg)
		if err != nil {
			return err
		}
		script += rs
	}
	if err := fw.applyLocked(ctx, cfg, script); err != nil {
		return err
	}
	if n := len(fw.relays) - len(relays); n > 0 {
		log.Printf("[isolation/firewall] uid %d closed: %d SOCKS5 UDP relay binding(s) removed", uid, n)
	}
	fw.cfg, fw.relays = cfg, relays
	delete(fw.tasks, uid)
	delete(fw.scope, uid)
	return nil
}

// openRelay binds a SOCKS5 UDP relay socket to its association's owner: from
// the commit on, the kernel accepts UDP to relay only from sockets of uid and
// drops it from every other uid, checked when each datagram is sent. It runs
// in audit and on alike (an ownership protection, like the datagram owner
// check), and fails closed: an error means the association must be refused.
// The returned release removes this binding only (the port may have been
// handed to a later association since).
func (fw *taskFirewall) openRelay(ctx context.Context, uid uint32, relay netip.AddrPort) (release func(ctx context.Context), err error) {
	relay = netip.AddrPortFrom(relay.Addr().Unmap(), relay.Port())
	fw.mu.Lock()
	defer fw.mu.Unlock()
	fw.relaySeq++
	id := fw.relaySeq
	next := make(map[netip.AddrPort]firewallRelay, len(fw.relays)+1)
	for ap, r := range fw.relays {
		next[ap] = r
	}
	// A binding left on this port is stale: its socket is closed (the port
	// could not be bound otherwise) and its release has not run yet.
	next[relay] = firewallRelay{uid: uid, id: id}
	if err := fw.applyRelaysLocked(ctx, next); err != nil {
		return nil, fmt.Errorf("bind SOCKS5 UDP relay %s to uid %d: %w", relay, uid, err)
	}
	var once sync.Once
	return func(ctx context.Context) {
		once.Do(func() { fw.closeRelay(ctx, relay, id) })
	}, nil
}

func (fw *taskFirewall) closeRelay(ctx context.Context, relay netip.AddrPort, id uint64) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if r, ok := fw.relays[relay]; !ok || r.id != id {
		return // replaced by a later association, or removed with its uid
	}
	next := make(map[netip.AddrPort]firewallRelay, len(fw.relays))
	for ap, r := range fw.relays {
		if ap != relay {
			next[ap] = r
		}
	}
	if err := fw.applyRelaysLocked(ctx, next); err != nil {
		// The kernel keeps the binding (owner only, its socket closed) until
		// the watchdog renders the table again without it.
		log.Printf("[isolation/firewall] remove SOCKS5 UDP relay %s: %v; the reconciliation removes it", relay, err)
		fw.relays = next
		fw.cfg.RelayUDP = relayList(next)
	}
}

// applyRelaysLocked replaces the relay sets with next. fw.mu held.
func (fw *taskFirewall) applyRelaysLocked(ctx context.Context, next map[netip.AddrPort]firewallRelay) error {
	cfg := fw.cfg
	cfg.RelayUDP = relayList(next)
	script, err := egressfw.RenderRelays(cfg)
	if err != nil {
		return err
	}
	if err := fw.applyLocked(ctx, cfg, script); err != nil {
		return err
	}
	fw.relays = next
	fw.cfg.RelayUDP = cfg.RelayUDP
	return nil
}

// removeUID closes uid (release, step 1): its chain and sets are removed; it
// stays policed and reaches only the local listeners and DNS.
func (fw *taskFirewall) removeUID(ctx context.Context, uid uint32) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	old := fw.tasks[uid]
	if err := fw.removeLocked(ctx, uid); err != nil {
		return fmt.Errorf("remove the firewall chain of executor uid %d: %w", uid, err)
	}
	// A teardown failure fails the release's network step: the uid is still
	// reaped, then quarantined.
	if err := fw.teardown(ctx, uid, old.Allow, nil); err != nil {
		return fmt.Errorf("end the direct flows of executor uid %d: %w", uid, err)
	}
	return nil
}

// teardown ends the direct flows of uid to removed destinations that keep
// no longer covers, after the ruleset change (design 5.7.1), retrying
// (firewallTeardownBackoff) before it returns the error. In audit nothing is
// torn down (audit confines nothing): the destinations are logged.
func (fw *taskFirewall) teardown(ctx context.Context, uid uint32, removed, keep []egressfw.Allow) error {
	if fw.o.Teardown == nil || len(removed) == 0 {
		return nil
	}
	if !fw.o.Enforce {
		log.Printf("[isolation/firewall] audit: uid %d lost %d direct destination(s); its direct flows to them are left open", uid, len(removed))
		return nil
	}
	var err error
	for i := 0; ; i++ {
		if err = fw.o.Teardown(ctx, uid, removed, keep); err == nil {
			return nil
		}
		log.Printf("[isolation/firewall] uid %d: direct-flow teardown (try %d): %v", uid, i+1, err)
		if i == len(firewallTeardownBackoff) || errors.Is(err, egressfw.ErrDestroyUnsupported) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(firewallTeardownBackoff[i]):
		}
	}
}

// refreshLocal renders the local listener sets again (a listener appeared
// or went).
func (fw *taskFirewall) refreshLocal(ctx context.Context) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	cfg := fw.baseConfig()
	if sameAddrPorts(cfg.LocalTCP, fw.cfg.LocalTCP) && sameAddrPorts(cfg.LocalUDP, fw.cfg.LocalUDP) {
		return nil
	}
	script, err := egressfw.RenderLocal(cfg)
	if err != nil {
		return err
	}
	if err := fw.applyLocked(ctx, cfg, script); err != nil {
		return fmt.Errorf("firewall: refresh the local listeners: %w", err)
	}
	fw.cfg = cfg
	return nil
}

func sameAddrPorts(a, b []netip.AddrPort) bool {
	key := func(l []netip.AddrPort) string {
		s := make([]string, 0, len(l))
		for _, ap := range l {
			s = append(s, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String())
		}
		sort.Strings(s)
		return strings.Join(s, ",")
	}
	return key(a) == key(b)
}

// spawnAllowed reports whether a process of uid may start. Only `on`
// refuses: the table is not installed or not as applied, uid failed
// closed, or the DNS stub does not serve.
func (fw *taskFirewall) spawnAllowed(uid uint32) error {
	if fw == nil || !fw.o.Enforce {
		return nil
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if !fw.healthy {
		return fmt.Errorf("the egress firewall is not installed (%s): no agent process may start", fw.lastErr)
	}
	if why, bad := fw.failed[uid]; bad {
		return fmt.Errorf("executor uid %d failed closed (%s): no process of it may start until the firewall is reconciled", uid, why)
	}
	if fw.o.DNSReady != nil {
		if err := fw.o.DNSReady(); err != nil {
			return fmt.Errorf("the DNS stub is not serving (%v): no agent process may start", err)
		}
	}
	return nil
}

// expectedLocked is the state the kernel should hold.
func (fw *taskFirewall) expectedLocked() egressfw.State {
	tasks := make([]egressfw.Task, 0, len(fw.tasks))
	for _, t := range fw.tasks {
		tasks = append(tasks, t)
	}
	return egressfw.Expect(fw.cfg, tasks, fw.gen)
}

// check is one watchdog pass: the table is read back and compared with what
// was last applied; a difference (or a failed transaction since the last
// pass) renders it again from the source, and if that fails every policed
// uid fails closed. It returns the differences found.
func (fw *taskFirewall) check(ctx context.Context) (drift []string, err error) {
	fw.mu.Lock()
	switch {
	case fw.dirty:
		drift = []string{"a transaction failed: " + fw.lastErr}
	default:
		got, ierr := fw.o.Backend.inspect(ctx, firewallTable)
		switch {
		case errors.Is(ierr, egressfw.ErrTableAbsent):
			drift = []string{"table missing"}
		case ierr != nil:
			drift = []string{"cannot read the table: " + ierr.Error()}
		default:
			drift = fw.expectedLocked().Diff(got)
		}
	}
	if len(drift) == 0 {
		fw.mu.Unlock()
		return nil, nil
	}
	log.Printf("[isolation/firewall] ALERT: table %s differs from generation %d: %s; rendering it again", firewallTable, fw.gen, strings.Join(drift, "; "))
	err = fw.reconcileLocked(ctx, "watchdog")
	var fails []firewallFailure
	if err != nil {
		fw.healthy = false
		fw.failAllLocked("the firewall could not be restored: " + err.Error())
	}
	fails = append(fails, fw.takeDeferredLocked()...)
	fw.mu.Unlock()
	if err != nil {
		log.Printf("[isolation/firewall] %v", err)
	}
	fw.failClosed(fails)
	return drift, err
}

func (fw *taskFirewall) failClosed(fails []firewallFailure) {
	seen := map[uint32]bool{}
	for _, f := range fails {
		if seen[f.uid] {
			continue // listed by a full render and by the watchdog
		}
		seen[f.uid] = true
		log.Printf("[isolation/firewall] uid %d fails closed: %s", f.uid, f.why)
		if fw.o.FailClosed != nil {
			fw.o.FailClosed(f.uid, f.scope, f.why)
		}
	}
}

// run is the watchdog: a check every period (and right after a failed
// transaction), a full reconciliation every reconcileEvery.
func (fw *taskFirewall) run(ctx context.Context, period, reconcileEvery time.Duration) {
	tick := time.NewTicker(period)
	defer tick.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-fw.kick:
		}
		cctx, cancel := context.WithTimeout(ctx, firewallOpTimeout)
		if time.Since(last) >= reconcileEvery {
			if err := fw.reconcile(cctx, "periodic reconciliation"); err != nil {
				log.Printf("[isolation/firewall] %v", err)
			}
			last = time.Now()
		}
		_, _ = fw.check(cctx)
		cancel()
	}
}

// --- Manager wiring ---

// firewallCtx bounds a firewall operation started by a hook.
func firewallCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), firewallOpTimeout)
}

// firewallEnsure installs the chain of a scope's uid (EnsureTaskIdentity).
func (m *Manager) firewallEnsure(ctx context.Context, scope pgdb.TargetScopeRef, uid uint32) error {
	if m == nil || m.firewall == nil {
		return nil
	}
	return m.firewall.ensureScope(ctx, scope, uid)
}

// firewallSpawnCheck refuses a process of uid while the firewall cannot
// confine it (`on` only).
func (m *Manager) firewallSpawnCheck(uid uint32) error {
	if m == nil || m.firewall == nil {
		return nil
	}
	return m.firewall.spawnAllowed(uid)
}

// firewallRefresh renders the scope's sets again (its pins or rules changed).
func (m *Manager) firewallRefresh(scope pgdb.TargetScopeRef, why string) {
	if m == nil || m.firewall == nil {
		return
	}
	ctx, cancel := firewallCtx()
	defer cancel()
	m.firewall.refreshScope(ctx, scope, why)
}

// firewallRefreshAll renders every uid's sets again (a global rule or the
// global egress proxy changed).
func (m *Manager) firewallRefreshAll(why string) {
	if m == nil || m.firewall == nil {
		return
	}
	ctx, cancel := firewallCtx()
	defer cancel()
	m.firewall.refreshAll(ctx, why)
}

// firewallRemove closes a uid whose release began.
func (m *Manager) firewallRemove(ctx context.Context, uid uint32) error {
	if m == nil || m.firewall == nil {
		return nil
	}
	return m.firewall.removeUID(ctx, uid)
}

// firewallRelayGuard is the traffic.RelayGuard of the SOCKS5 UDP relay:
// each association's relay port is bound to its owner's uid in the firewall
// before the ASSOCIATE reply.
type firewallRelayGuard struct{ fw *taskFirewall }

func (g firewallRelayGuard) RelayPortOpened(uid uint32, relay netip.AddrPort) (func(), error) {
	ctx, cancel := firewallCtx()
	defer cancel()
	release, err := g.fw.openRelay(ctx, uid, relay)
	if err != nil {
		return nil, err
	}
	return func() {
		ctx, cancel := firewallCtx()
		defer cancel()
		release(ctx)
	}, nil
}

// firewallLocalListener adds a loopback listener every policed uid may reach
// (the CDP proxy, whose port is chosen at run time) and returns its removal.
func (m *Manager) firewallLocalListener(addr string) (remove func()) {
	if m == nil {
		return func() {}
	}
	m.fwLocalMu.Lock()
	if m.fwLocal == nil {
		m.fwLocal = map[string]int{}
	}
	m.fwLocal[addr]++
	m.fwLocalMu.Unlock()
	m.firewallRefreshLocal()
	var once sync.Once
	return func() {
		once.Do(func() {
			m.fwLocalMu.Lock()
			if m.fwLocal[addr]--; m.fwLocal[addr] <= 0 {
				delete(m.fwLocal, addr)
			}
			m.fwLocalMu.Unlock()
			m.firewallRefreshLocal()
		})
	}
}

func (m *Manager) firewallRefreshLocal() {
	if m.firewall == nil {
		return
	}
	ctx, cancel := firewallCtx()
	defer cancel()
	if err := m.firewall.refreshLocal(ctx); err != nil {
		log.Printf("[isolation/firewall] %v", err)
	}
}

// firewallLocals lists the loopback listeners of the server that agents use:
// the recording proxy, SOCKS5, the transparent listener and the extra ones
// (CDP proxy). The SOCKS5 UDP relay sockets (one ephemeral port per
// association) are not local listeners: each is bound to its owner's uid
// (openRelay), which the owner alone may reach.
func (m *Manager) firewallLocals() (tcp, udp []netip.AddrPort) {
	var addrs []string
	if m.traffic != nil {
		if a := proxyListenHost(m.traffic.ProxyAddr()); a != "" {
			addrs = append(addrs, a)
		}
		addrs = append(addrs, m.traffic.SOCKS5Addr(), m.traffic.TransparentTCPAddr())
	}
	m.fwLocalMu.Lock()
	for a := range m.fwLocal {
		addrs = append(addrs, a)
	}
	m.fwLocalMu.Unlock()
	for _, a := range addrs {
		if a == "" {
			continue
		}
		aps, err := loopbackListenAddrs(a)
		if err != nil {
			log.Printf("[isolation/firewall] listener %s: %v; agents cannot reach it", a, err)
			continue
		}
		tcp = append(tcp, aps...)
	}
	return tcp, udp
}

// proxyListenHost is host:port of a proxy URL (credentials dropped).
func proxyListenHost(raw string) string {
	raw = strings.TrimPrefix(strings.TrimPrefix(raw, "http://"), "https://")
	if i := strings.LastIndex(raw, "@"); i >= 0 {
		raw = raw[i+1:]
	}
	return strings.TrimSuffix(raw, "/")
}

// loopbackListenAddrs maps a listener address to the loopback addresses an
// agent connects to: a wildcard bind is reached on 127.0.0.1 (and ::1 for an
// IPv6 wildcard), a loopback bind on itself. Any other address is refused:
// it is one of the container's own addresses, which policed uids may not
// reach.
func loopbackListenAddrs(addr string) ([]netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		// ":8788" (no host).
		if strings.HasPrefix(addr, ":") {
			ap, err = netip.ParseAddrPort("0.0.0.0" + addr)
		}
		if err != nil {
			return nil, err
		}
	}
	if ap.Port() == 0 {
		return nil, errors.New("no port")
	}
	a := ap.Addr().Unmap()
	switch {
	case a.IsLoopback():
		return []netip.AddrPort{netip.AddrPortFrom(a, ap.Port())}, nil
	case a.IsUnspecified() && a.Is4():
		return []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), ap.Port())}, nil
	case a.IsUnspecified():
		return []netip.AddrPort{
			netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), ap.Port()),
			netip.AddrPortFrom(netip.IPv6Loopback(), ap.Port()),
		}, nil
	}
	return nil, fmt.Errorf("bound to %s, not loopback", a)
}
