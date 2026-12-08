package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	pgdb "github.com/klinux/artex/db"
	"github.com/klinux/artex/egressfw"
	"github.com/klinux/artex/execid"
	"github.com/klinux/artex/intercept"
	"github.com/klinux/artex/traffic"
)

// Task attribution of the agent-facing listeners (design 5.7, phases P2a and
// P2b): the traffic package asks who owns each client socket
// (traffic.Attributor); this file answers from the kernel
// (egressfw.SocketOwner, egressfw.UDPSocketOwner) and the identity registry
// (taskIdentities.scopeOfUID), and logs, in audit mode, what the target gate
// would decide for each task connection. In `on` mode the task gate
// (trafficgate.go) decides them; `on` is still refused at start-up.
//
// Seam for P2c: the connection registry registers admitted flows by
// traffic.Attribution.Scope at the admission points of traffic/gate.go.

// taskAttributor implements traffic.Attributor.
type taskAttributor struct {
	ids    *taskIdentities
	legacy uint32
	rng    execid.UIDRange
	owner  func(peer, dst netip.AddrPort) (uint32, error)
	// udpOwner names the owner of a UDP datagram's source socket
	// (egressfw.UDPSocketOwner); nil fails every datagram closed.
	udpOwner func(client, relay netip.AddrPort) (uint32, error)
	audit    *connAudit
}

// UDPOwner implements traffic.UDPOwnerAttributor.
func (a *taskAttributor) UDPOwner(client, relay netip.AddrPort) (uint32, error) {
	if a.udpOwner == nil {
		return 0, egressfw.ErrUnsupported
	}
	return a.udpOwner(client, relay)
}

// Attribute resolves the client socket's owner and maps it to a scope. Any
// doubt is OwnerUnknown or OwnerUnattributed, never a scope.
func (a *taskAttributor) Attribute(peer, dst netip.AddrPort) traffic.Attribution {
	uid, err := a.owner(peer, dst)
	if err != nil {
		return traffic.Attribution{Class: traffic.OwnerUnknown, Reason: err.Error()}
	}
	switch {
	case uid == 0:
		return traffic.Attribution{Class: traffic.OwnerServer, UID: uid}
	case uid == a.legacy:
		return traffic.Attribution{Class: traffic.OwnerUntasked, UID: uid}
	case !a.rng.Contains(uid):
		return traffic.Attribution{Class: traffic.OwnerUnattributed, UID: uid, Reason: "uid outside the task range " + a.rng.String()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	scope, ok, why, err := a.ids.scopeOfUID(ctx, uid)
	if err != nil {
		return traffic.Attribution{Class: traffic.OwnerUnknown, UID: uid, Reason: "identity lookup: " + err.Error()}
	}
	if !ok {
		return traffic.Attribution{Class: traffic.OwnerUnattributed, UID: uid, Reason: why}
	}
	return traffic.Attribution{Class: traffic.OwnerTask, UID: uid, Scope: scope}
}

// Observe hands the connection to the audit log (non-blocking).
func (a *taskAttributor) Observe(ev traffic.ConnEvent) {
	if a.audit != nil {
		a.audit.observe(ev)
	}
}

// scopeTarget is the target-gate scope of an attributed connection: the
// task's (from the live task, so its opt-in flag is read live) or the
// conversation's (its stored flag). ok is false for a task this server does
// not hold and for a conversation that cannot be read.
func (m *Manager) scopeTarget(s pgdb.TargetScopeRef) (intercept.TargetScope, bool) {
	if s.TaskID > 0 {
		t, ok := m.Task(strconv.FormatInt(s.TaskID, 10))
		if !ok {
			return intercept.TargetScope{}, false
		}
		return t.targetScope(0), true
	}
	if s.ConversationID > 0 && m.pg != nil {
		c, err := m.pg.GetConversation(s.ConversationID)
		if err != nil || c == nil {
			return intercept.TargetScope{}, false
		}
		gate := c.TargetGate
		return intercept.TargetScope{ConversationID: c.ID, Enabled: func() bool { return gate }, Interceptor: m.interceptor}, true
	}
	return intercept.TargetScope{}, false
}

// Audit log of attributed connections.
const (
	// auditWindow: one line per key (owner, listener, destination) per window;
	// the next line carries how many were folded into it.
	auditWindow = time.Minute
	// auditLinesPerSecond caps the audit lines of the whole process; the rest
	// is counted and reported once per auditWindow.
	auditLinesPerSecond = 20
	auditQueue          = 1024
	auditMaxKeys        = 8192
)

// connAudit logs attributed connections in audit mode: each connection of a
// task uid with its scope, destination and what the scope's target gate
// would decide (a dry run, nothing is refused), and each connection of a
// non-root, non-legacy uid that maps to no scope as an anomaly. Connections
// of the server and of the untasked executor are not logged.
type connAudit struct {
	ch       chan traffic.ConnEvent
	evaluate func(ctx context.Context, ev traffic.ConnEvent) (would string, dr intercept.DryRun)
	log      func(level slog.Level, msg string, args ...any)
	now      func() time.Time

	mu   sync.Mutex
	seen map[string]*auditKey
	// per-second budget
	second time.Time
	lines  int

	dropped    atomic.Int64 // queue full
	suppressed atomic.Int64 // over the per-second budget
}

type auditKey struct {
	last    time.Time
	repeats int
}

func newConnAudit(evaluate func(context.Context, traffic.ConnEvent) (string, intercept.DryRun)) *connAudit {
	return &connAudit{
		ch:       make(chan traffic.ConnEvent, auditQueue),
		evaluate: evaluate,
		log: func(level slog.Level, msg string, args ...any) {
			slog.Log(context.Background(), level, msg, args...)
		},
		now:  time.Now,
		seen: map[string]*auditKey{},
	}
}

// observe queues the event; a full queue drops it (counted).
func (a *connAudit) observe(ev traffic.ConnEvent) {
	switch ev.Attr.Class {
	case traffic.OwnerServer, traffic.OwnerUntasked:
		return
	}
	select {
	case a.ch <- ev:
	default:
		a.dropped.Add(1)
	}
}

// run logs queued events until ctx ends.
func (a *connAudit) run(ctx context.Context) {
	tick := time.NewTicker(auditWindow)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			a.flushCounters()
		case ev := <-a.ch:
			a.handle(ctx, ev)
		}
	}
}

func (a *connAudit) flushCounters() {
	d, s := a.dropped.Swap(0), a.suppressed.Swap(0)
	if d > 0 || s > 0 {
		a.log(slog.LevelWarn, "[isolation/audit] connection audit lines not logged", "queue_full", d, "rate_limited", s)
	}
}

// admit applies the per-key window and the process budget. It returns the
// number of earlier events of the key folded into this line.
func (a *connAudit) admit(key string) (repeats int, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	k := a.seen[key]
	if k != nil && now.Sub(k.last) < auditWindow {
		k.repeats++
		return 0, false
	}
	if now.Sub(a.second) >= time.Second {
		a.second, a.lines = now, 0
	}
	if a.lines >= auditLinesPerSecond {
		a.suppressed.Add(1)
		return 0, false
	}
	a.lines++
	if k == nil {
		if len(a.seen) >= auditMaxKeys {
			for kk, v := range a.seen {
				if now.Sub(v.last) >= auditWindow {
					delete(a.seen, kk)
				}
			}
			if len(a.seen) >= auditMaxKeys {
				clear(a.seen)
			}
		}
		k = &auditKey{}
		a.seen[key] = k
	}
	repeats, k.repeats, k.last = k.repeats, 0, now
	return repeats, true
}

func (a *connAudit) handle(ctx context.Context, ev traffic.ConnEvent) {
	at := ev.Attr
	key := fmt.Sprintf("%s|%d|%s|%s", at.Class, at.UID, ev.Kind, ev.Dest)
	repeats, ok := a.admit(key)
	if !ok {
		return
	}
	if at.Attributed() {
		ectx, cancel := context.WithTimeout(ctx, 5*time.Second)
		would, dr := a.evaluate(ectx, ev)
		cancel()
		args := []any{"listener", ev.Kind, "uid", at.UID, "scope", scopeLabel(at.Scope), "dest", ev.Dest, "would", would}
		if dr.Code != "" {
			args = append(args, "code", dr.Code)
		}
		if dr.Cover != "" {
			args = append(args, "cover", dr.Cover)
		}
		if dr.Reason != "" {
			args = append(args, "reason", dr.Reason)
		}
		a.log(slog.LevelInfo, "[isolation/audit] task connection", append(args, "repeats", repeats)...)
		return
	}
	args := []any{"listener", ev.Kind, "owner", string(at.Class), "dest", ev.Dest}
	if at.Class != traffic.OwnerUnknown || at.UID != 0 {
		args = append(args, "uid", at.UID)
	}
	a.log(slog.LevelWarn, "[isolation/audit] unattributed connection", append(args, "reason", at.Reason, "repeats", repeats)...)
}

// auditEvaluator is the dry run of the scope's target gate for an event.
func (m *Manager) auditEvaluator(ctx context.Context, ev traffic.ConnEvent) (string, intercept.DryRun) {
	scope, ok := m.scopeTarget(ev.Attr.Scope)
	if !ok {
		return "unknown", intercept.DryRun{Reason: "the scope is not live on this server"}
	}
	dr := m.interceptor.DryRunTarget(ctx, scope, "artex-proxy/"+ev.Kind, ev.Dest)
	if dr.Allowed {
		return "allow", dr
	}
	return "block", dr
}

// StartTrafficAttribution installs the task attribution on the recording
// proxy, SOCKS5 and transparent listeners when per-task isolation is in
// audit or on mode with the per-task layout. With the flag off nothing is
// installed and no lookup ever runs. It must run after ApplyTaskLayout and
// before agent processes start.
//
// audit: connections are attributed and logged with a dry run of the gate;
// nothing is refused, except SOCKS5 UDP datagrams of another uid than the
// association's (that check is on whenever attribution is). on: the task
// gate (taskGate) also decides every connection. `on` is refused at start-up
// until the connection registry (P2c) and the firewall (P3) exist, so the
// enforcing path runs only in tests for now.
func StartTrafficAttribution(ctx context.Context, m *Manager, priv ExecPrivilege) {
	iso := m.TaskIsolation()
	if iso.Mode == execid.ModeOff || !m.PerTaskLayout() || m.traffic == nil {
		return
	}
	if err := egressfw.ProbeSocketOwner(); err != nil {
		// Attribution stays installed: every connection is then "unknown",
		// logged as such and, when enforcing, refused.
		slog.Error("[isolation] socket owner lookup unavailable: proxy connections cannot be attributed to tasks", "err", err)
	}
	if err := egressfw.ProbeUDPSocketOwner(); err != nil {
		slog.Error("[isolation] UDP socket owner lookup unavailable: every SOCKS5 UDP datagram will be dropped", "err", err)
	}
	// D8: agents get the local proxy also with capture off; it then only
	// forwards (no TLS interception, nothing recorded).
	m.traffic.SetForwardOnly(func() bool { return !m.TrafficEnabled() })
	if m.pg != nil {
		m.syncBrowserMCPProxy() // the browser MCP gets the local proxy too
	}
	audit := newConnAudit(m.auditEvaluator)
	go audit.run(ctx)
	m.traffic.SetAttributor(&taskAttributor{
		ids: m.identities, legacy: priv.UID, rng: iso.Range, owner: egressfw.SocketOwner,
		udpOwner: egressfw.UDPSocketOwner, audit: audit,
	})
	// Mutual TLS with a target: the proxy presents the client certificate the
	// operator registered for the connection's task and host. It needs the
	// attribution above to tell whose connection it is.
	if m.pg != nil {
		pg := m.pg
		m.traffic.SetClientCertLookup(func(scope pgdb.TargetScopeRef, host string) (*tls.Certificate, error) {
			return pg.TaskClientCertFor(scope.TaskID, host)
		})
	}
	if iso.Mode == execid.ModeOn {
		m.installTaskGate()
		slog.Info("[isolation] proxy connections are attributed to tasks by socket owner and gated per task", "mode", iso.Mode)
		return
	}
	slog.Info("[isolation] proxy connections are attributed to tasks by socket owner (audit: logged, not enforced)", "mode", iso.Mode)
}

// installTaskGate makes the listeners enforce the task gate (design 5.7).
func (m *Manager) installTaskGate() {
	m.traffic.SetGate(&taskGate{scope: m.scopeTarget, ic: m.interceptor})
}
