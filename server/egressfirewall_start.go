package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egressfw"
	"github.com/Autumn-27/artex/execid"
)

// StartTaskFirewall installs the per-uid egress firewall (design 5.4, P3a)
// when per-task isolation is in audit or on mode with the per-task layout. It
// must run after ApplyTaskLayout and before any agent process starts (tasks
// are restored by server.New, after it). A failed install does not stop the
// server: in `on` every agent process start is then refused until the
// watchdog manages to install the table (design 5.10); in `audit` it is
// logged. Whenever the firewall is not wanted (the flag off, or the shared
// layout in any mode: every revert path of design 5.11), a table a previous
// start left behind is removed. Every piece of kernel state the firewall
// installs lives in that one table (the filter chains, the DNS redirect and
// its rate set, the relay bindings, the ct mark rule), so deleting it leaves
// nothing behind.
func StartTaskFirewall(ctx context.Context, m *Manager, priv ExecPrivilege) {
	iso := m.TaskIsolation()
	if !firewallWanted(m.PerTaskLayout(), iso.Mode) {
		removeStaleFirewall(ctx, staleFirewallWhy(m.PerTaskLayout(), iso.Mode), iso.Mode, nftStaleOps())
		return
	}
	opts := m.firewallOptions(iso, priv)
	startTaskDNS(ctx, &opts) // before the table: the redirect needs the stub (5.10)
	fw := newTaskFirewall(opts)
	m.firewall = fw
	// SOCKS5 UDP relay ports bound to their owner at send time, in audit and
	// on (an ownership protection). Installed before the first render: an
	// association is refused until a render has created the relay sets.
	if m.traffic != nil {
		m.traffic.SetRelayGuard(firewallRelayGuard{fw: fw})
	}
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		if iso.Mode == execid.ModeOn {
			log.Printf("[isolation/firewall] %v; no agent process may start until it is installed (the watchdog retries)", err)
		} else {
			log.Printf("[isolation/firewall] audit: %v (nothing is confined in audit; the watchdog retries)", err)
		}
	}
	go fw.run(ctx, firewallWatchdogPeriod, firewallReconcileEvery)
}

// firewallOptions builds the production configuration: the database as the
// source, nft as the backend, the deny set and DNS resolvers of this
// container.
func (m *Manager) firewallOptions(iso TaskIsolation, priv ExecPrivilege) firewallOptions {
	policed := []egressfw.UIDRange{{First: iso.Range.Low, Last: iso.Range.High}}
	var untasked uint32
	if priv.UID > 0 && !iso.Range.Contains(uint32(priv.UID)) {
		untasked = uint32(priv.UID)
		policed = append(policed, egressfw.UIDRange{First: untasked, Last: untasked})
	}
	return firewallOptions{
		Enforce:   iso.Mode == execid.ModeOn,
		Policed:   policed,
		Untasked:  untasked,
		Locals:    m.firewallLocals,
		Resolvers: resolvConfServers("/etc/resolv.conf"),
		Deny:      containerDeny(),
		Source:    m.firewallSource(),
		Backend:   nftBackend(),
		// P3c: SOCK_DESTROY of the uid's sockets to the removed destinations,
		// then its conntrack entries by mark.
		Teardown:   directFlowTeardown,
		Probe:      egressfw.ProbeTeardown,
		Sweep:      sweepDirectFlows,
		LiveUIDs:   livePolicedUIDs,
		FailClosed: m.firewallFailClosed,
	}
}

// firewallSource reads the active uids and the pins from the database.
func (m *Manager) firewallSource() firewallSource {
	return firewallSource{
		active: func(ctx context.Context) ([]firewallScope, error) {
			rows, err := m.pg.ExecIdentitiesInState(ctx, pgdb.ExecIdentityActive)
			if err != nil {
				return nil, err
			}
			out := make([]firewallScope, 0, len(rows))
			for _, r := range rows {
				s := r.Scope()
				if m.identities != nil && m.identities.isReleasing(s) {
					continue // closed: its release runs in this process
				}
				out = append(out, firewallScope{UID: r.UID, Scope: s})
			}
			return out, nil
		},
		pins: func(_ context.Context, scope pgdb.TargetScopeRef) ([]*pgdb.TargetPin, error) {
			return m.pg.ListTargetPins(scope)
		},
		blockRules: func(_ context.Context, scope pgdb.TargetScopeRef) ([]pgdb.AssetInterceptRule, error) {
			rules, err := m.pg.ListAssetInterceptRules()
			if err != nil || scope.TaskID == 0 {
				return rules, err
			}
			block, _, err := m.pg.Assets().TaskInterceptRulesSplit(scope.TaskID)
			if err != nil {
				return nil, err
			}
			return append(rules, block...), nil
		},
		// Behind the global egress proxy the proxy chooses the address: every
		// pin is name-only, and a direct connection would bypass that proxy.
		nameOnly: func() bool {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.globalProxy != ""
		},
	}
}

// firewallFailClosed stops what uid runs when the firewall cannot confine it:
// its proxied flows are revoked and its processes reaped. New processes are
// refused by the spawn check until a reconciliation succeeds.
func (m *Manager) firewallFailClosed(uid uint32, scope *pgdb.TargetScopeRef, why string) {
	if scope != nil {
		m.revokeScopeFlows(*scope, "egress firewall failed closed: "+why)
	}
	if r := m.identities; r != nil && r.release.reap != nil && m.PerTaskLayout() {
		if err := r.release.reap(uid); err != nil {
			log.Printf("[isolation/firewall] reap executor uid %d: %v", uid, err)
		}
	}
}

// directFlowTeardown ends the direct flows of uid to the removed
// destinations keep no longer covers (design 5.7.1, P3c): its sockets to
// them are destroyed first (SOCK_DESTROY: the agent sees ECONNABORTED), then
// their conntrack entries, marked with the uid, are deleted (with the entry
// a destroyed socket's reset left). A kernel without SOCK_DESTROY is an
// error like any other: the ruleset filters output only, so a surviving
// socket could still read what was received or is in flight (the start-up
// probe reports it before any task runs).
func directFlowTeardown(_ context.Context, uid uint32, removed, keep []egressfw.Allow) error {
	f := egressfw.FlowFilter{UID: uid, Removed: removed, Keep: keep}
	socks, serr := egressfw.DestroySockets(f)
	entries, cerr := egressfw.FlushConntrack(f)
	if socks > 0 || entries > 0 {
		log.Printf("[isolation/firewall] uid %d: %d direct socket(s) destroyed, %d conntrack entr(ies) deleted", uid, socks, entries)
	}
	return errors.Join(serr, cerr)
}

// sweepDirectFlows is the start-up sweep: the sockets of policed uids to
// destinations they do not keep are destroyed, then the conntrack entries
// marked with a policed uid that are not kept are deleted. A socket opened
// before any table existed has no marked entry; destroying it is enough (an
// unmarked entry cannot carry a packet past the sets).
func sweepDirectFlows(s egressfw.Sweep) error {
	socks, serr := egressfw.SweepSockets(s)
	entries, cerr := egressfw.SweepConntrack(s)
	log.Printf("[isolation/firewall] start-up sweep: %d direct socket(s) destroyed, %d conntrack entr(ies) deleted", socks, entries)
	return errors.Join(serr, cerr)
}

// firewallWanted reports whether this start installs the per-uid firewall:
// only the per-task layout in audit or on.
func firewallWanted(perTask bool, mode execid.Mode) bool {
	return perTask && mode != execid.ModeOff
}

func staleFirewallWhy(perTask bool, mode execid.Mode) string {
	if !perTask {
		return fmt.Sprintf("the layout is shared (mode %s)", mode)
	}
	return "task isolation is off"
}

// staleOps are the kernel operations removeStaleFirewall uses (nft in
// production, fakes in tests).
type staleOps struct {
	inspect func(ctx context.Context, table string) (egressfw.State, error)
	apply   func(ctx context.Context, script string) error
	haveNft func() bool
	// netAdmin reports whether the process holds CAP_NET_ADMIN in its
	// effective set; an error means unknown.
	netAdmin func() (bool, error)
}

func nftStaleOps() staleOps {
	return staleOps{
		inspect:  egressfw.Inspect,
		apply:    func(ctx context.Context, script string) error { return egressfw.Apply(ctx, script, false) },
		haveNft:  func() bool { _, err := exec.LookPath(egressfw.NFT); return err == nil },
		netAdmin: func() (bool, error) { return procNetAdmin("/proc/self/status") },
	}
}

const capNetAdmin = 12

// procNetAdmin reads CapEff from a /proc status file.
func procNetAdmin(path string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			bits, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			if err != nil {
				return false, fmt.Errorf("parse CapEff %q: %w", strings.TrimSpace(v), err)
			}
			return bits&(1<<capNetAdmin) != 0, nil
		}
	}
	return false, fmt.Errorf("no CapEff in %s", path)
}

// lacksNetAdmin reports whether a failure comes from the missing capability:
// CapEff without CAP_NET_ADMIN, or, when CapEff cannot be read, an nft error
// that is a permission refusal (EPERM). Any other error is not.
func (ops staleOps) lacksNetAdmin(errs ...error) bool {
	if ops.netAdmin != nil {
		if has, err := ops.netAdmin(); err == nil {
			return !has
		}
	}
	for _, e := range errs {
		if e != nil && (errors.Is(e, syscall.EPERM) || strings.Contains(e.Error(), "Operation not permitted")) {
			return true
		}
	}
	return false
}

// staleFailure logs a removal that did not happen. The expected case, the
// flag off in a container without NET_ADMIN (an older compose: no table can
// have been installed by this container's server), is a plain notice; in
// audit or on, or when the capability is there, it is an ALERT.
func staleFailure(mode execid.Mode, ops staleOps, msg string, errs ...error) {
	if mode == execid.ModeOff && ops.lacksNetAdmin(errs...) {
		log.Printf("[isolation/firewall] notice: %s (no NET_ADMIN: expected with task isolation off)", msg)
		return
	}
	log.Printf("[isolation/firewall] ALERT: %s", msg)
}

// removeStaleFirewall deletes the firewall table a previous per-task start
// left behind, idempotently, and logs what it removed. No table: nothing is
// logged. The listing failing for another reason (no NET_ADMIN, an unreadable
// listing) still tries the delete, which is a no-op when the table is absent;
// if that fails too the table may remain and an ALERT is logged (a notice
// with the flag off and no NET_ADMIN, staleFailure). Without nft in the image
// there is nothing to remove (it could not have been installed).
func removeStaleFirewall(ctx context.Context, why string, mode execid.Mode, ops staleOps) {
	if ops.haveNft != nil && !ops.haveNft() {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	st, err := ops.inspect(cctx, firewallTable)
	switch {
	case errors.Is(err, egressfw.ErrTableAbsent):
		return
	case err != nil:
		// Create-then-delete: removes the table if it is there, succeeds if not.
		script := fmt.Sprintf("table inet %s {}\ndelete table inet %s\n", firewallTable, firewallTable)
		if aerr := ops.apply(cctx, script); aerr != nil {
			staleFailure(mode, ops, fmt.Sprintf("%s, but a table %s left by a previous per-task start cannot be checked (%v) or removed (%v)", why, firewallTable, err, aerr), err, aerr)
			return
		}
		log.Printf("[isolation/firewall] %s: table %s removed if present (listing failed: %v)", why, firewallTable, err)
		return
	}
	if aerr := ops.apply(cctx, "delete table inet "+firewallTable+"\n"); aerr != nil {
		staleFailure(mode, ops, fmt.Sprintf("%s, but the table %s left by a previous per-task start could not be removed: %v", why, firewallTable, aerr), aerr)
		return
	}
	log.Printf("[isolation/firewall] %s: table %s left by a previous per-task start removed (%s)", why, firewallTable, describeState(st))
}

// describeState summarises a removed table for the log.
func describeState(st egressfw.State) string {
	chains := make([]string, 0, len(st.Chains))
	for c := range st.Chains {
		chains = append(chains, c)
	}
	sort.Strings(chains)
	sets := make([]string, 0, len(st.Sets))
	for name, n := range st.Sets {
		sets = append(sets, fmt.Sprintf("%s=%d", name, n))
	}
	sort.Strings(sets)
	return fmt.Sprintf("chains [%s], set elements [%s]", strings.Join(chains, " "), strings.Join(sets, " "))
}

// resolvConfServers reads the nameservers of a resolv.conf, on port 53.
func resolvConfServers(path string) []netip.AddrPort {
	f, err := os.Open(path)
	if err != nil {
		log.Printf("[isolation/firewall] read %s: %v; agents get no DNS", path, err)
		return nil
	}
	defer f.Close()
	var out []netip.AddrPort
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(fields[1])
		if err != nil || a.Zone() != "" {
			continue
		}
		out = append(out, netip.AddrPortFrom(a.Unmap(), 53))
	}
	return out
}

// containerDeny is what no task may reach directly besides egressfw's
// built-in list: the container's own addresses and the networks they sit in
// (the Docker subnet: other containers, the gateway), and the database host.
func containerDeny() []netip.Prefix {
	var out []netip.Prefix
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		log.Printf("[isolation/firewall] list the container's addresses: %v", err)
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue // built in
		}
		ones, _ := ipn.Mask.Size()
		out = append(out, netip.PrefixFrom(ip, ip.BitLen()), netip.PrefixFrom(ip, ones).Masked())
	}
	if dsn, _, err := pgdb.DSN(); err == nil {
		for _, h := range dsnHosts(dsn) {
			out = append(out, hostPrefixes(h)...)
		}
	}
	return out
}

// dsnHosts returns the host names of a PostgreSQL DSN (URL or key=value).
// Unix socket paths are left out.
func dsnHosts(dsn string) []string {
	var raw string
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return nil
		}
		raw = u.Host
		if i := strings.LastIndex(raw, ":"); i > 0 && !strings.HasSuffix(raw, "]") {
			raw = raw[:i]
		}
		raw = strings.Trim(raw, "[]")
	} else {
		for _, f := range strings.Fields(dsn) {
			if v, ok := strings.CutPrefix(f, "host="); ok {
				raw = strings.Trim(v, "'")
			}
		}
	}
	var out []string
	for _, h := range strings.Split(raw, ",") {
		h = strings.TrimSpace(h)
		if h != "" && !strings.HasPrefix(h, "/") {
			out = append(out, h)
		}
	}
	return out
}

func hostPrefixes(h string) []netip.Prefix {
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		return []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	if err != nil {
		log.Printf("[isolation/firewall] resolve the database host %s: %v", h, err)
		return nil
	}
	var out []netip.Prefix
	for _, a := range ips {
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}
