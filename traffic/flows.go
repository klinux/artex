package traffic

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// Connection registry (design 5.7.1, phase P2c-1).
//
// Every admission the gate gives (gate.go: recording proxy CONNECT,
// intercepted or passthrough, and plain HTTP, a destination decided at the
// dial hook or the upstream proxy lookup, SOCKS5 CONNECT, each destination of
// a SOCKS5 UDP association, a transparent connection) gets a flowHandle at
// the decision, before anything is dialled. The handle holds the client
// connection (or the UDP association's closer) and, once dialled, the
// upstream connection; a revocation closes them all. An admission that has
// not dialled yet (the client trickles its body, waits out the pacing) is
// covered too: its Dial and UDP4 check the handle and refuse once it is
// revoked, and a connection dialled while the revocation runs is closed when
// it is attached.
//
// A decision in flight while its scope is revoked (between the gate's answer
// and the registration) is caught by the scope's epoch: begin reads it before
// the gate is asked, register compares, and a changed epoch gives a handle
// that is revoked from birth (the admission is refused).
//
// Lifecycle: register (at the decision) -> attach (each upstream connection
// the admission dials) -> release (the flow ended: the client connection
// closed, the SOCKS/transparent relay or the UDP association finished) or
// revoke (closes everything, refuses every later dial). Both remove the entry;
// both are idempotent.
//
// Triggers wired in P2c-1 (server): task paused or terminal, task deleted or
// archived, conversation deleted, and the uid release (at the draining step,
// before the reap): RevokeScope. The fine-grained triggers (pin revoked or
// superseded with other IPs, exemption or recon source removed, block or
// scope rule changed: entries the gate now refuses) are P2c-2 and use
// RevokeWhere with a predicate on FlowInfo.
//
// Each entry records what admitted it (AdmittedBy, from the Gate's
// Admission): the pin, stored exemption or recon source, the destination and
// the exact addresses. A keep-alive re-admission that takes over an earlier
// handle's connections (adopt) also takes over its AdmittedBy: a pooled
// upstream connection stays matched by the decision it was dialled for.

// AdmittedBy is what admitted a flow, as the gate reported it (Admission.By).
type AdmittedBy struct {
	// Cover: pin, name_only, stored, recon or gate_off ("" when the gate
	// did not say).
	Cover string
	// Host and Port are the destination as decided; Addrs the exact
	// addresses the decision approved (the only ones dialled, except through
	// the global egress proxy: ViaUpstream).
	Host        string
	Port        int
	Addrs       []string
	ViaUpstream bool
	// The pin (cover pin or name_only): id, version and key (host, port;
	// port 0 covers every port of the host).
	PinID      int64
	PinVersion int
	PinHost    string
	PinPort    int
	// Exemption is the TargetKey of the stored exemption (cover stored).
	Exemption string
	// ReconID is the recon source (cover recon).
	ReconID int64
}

func (a AdmittedBy) equal(b AdmittedBy) bool {
	if a.Cover != b.Cover || a.Host != b.Host || a.Port != b.Port || a.ViaUpstream != b.ViaUpstream ||
		a.PinID != b.PinID || a.PinVersion != b.PinVersion || a.PinHost != b.PinHost || a.PinPort != b.PinPort ||
		a.Exemption != b.Exemption || a.ReconID != b.ReconID || len(a.Addrs) != len(b.Addrs) {
		return false
	}
	for n := range a.Addrs {
		if a.Addrs[n] != b.Addrs[n] {
			return false
		}
	}
	return true
}

// FlowInfo describes a registered flow.
type FlowInfo struct {
	Scope db.TargetScopeRef
	// Kind is the listener kind (Conn* constants).
	Kind string
	// Dest is the destination as decided (host:port).
	Dest     string
	OpenedAt time.Time
	// Admits are the decisions whose connections the flow holds: its own
	// and, after a keep-alive re-admission, the earlier ones whose upstream
	// connection it reuses (distinct values only). A revocation matches when
	// any of them matches.
	Admits []AdmittedBy
}

// AdmittedWhere reports whether any decision the flow holds matches (fail
// closed: a flow whose gate reported nothing matches nothing here; a re-check
// catches it).
func (fi FlowInfo) AdmittedWhere(match func(AdmittedBy) bool) bool {
	for _, a := range fi.Admits {
		if match(a) {
			return true
		}
	}
	return false
}

// clone copies fi (its Admits are owned by the registry).
func (fi FlowInfo) clone() FlowInfo {
	fi.Admits = cloneAdmits(fi.Admits)
	return fi
}

func cloneAdmits(in []AdmittedBy) []AdmittedBy {
	if in == nil {
		return nil
	}
	out := make([]AdmittedBy, len(in))
	for n, a := range in {
		a.Addrs = append([]string(nil), a.Addrs...)
		out[n] = a
	}
	return out
}

// mergeAdmits adds the values of more that admits lacks.
func mergeAdmits(admits, more []AdmittedBy) []AdmittedBy {
next:
	for _, b := range more {
		for _, a := range admits {
			if a.equal(b) {
				continue next
			}
		}
		admits = append(admits, b)
	}
	return admits
}

type flowRegistry struct {
	mu      sync.Mutex
	byScope map[db.TargetScopeRef]map[*flowHandle]struct{}
	// epoch counts the revocations of each scope (begin/register), global
	// those across every scope (revokeAll).
	epoch  map[db.TargetScopeRef]uint64
	global uint64
	// betweenPhases, when set (tests), runs in invalidateAndClose after
	// every admission is invalidated and before any connection is closed.
	betweenPhases func()
}

// flowToken is the scope's epoch (and the global one) when a decision began.
type flowToken struct {
	scope  db.TargetScopeRef
	epoch  uint64
	global uint64
}

type flowHandle struct {
	reg  *flowRegistry
	info FlowInfo

	mu      sync.Mutex
	revoked string // the revocation's reason; "" while live
	done    bool   // released or revoked: no longer in the registry
	// client is the client connection (for UDP, the association's close).
	// Every admission of one client connection registers that same client,
	// so it is never transferred by adopt: only upstream moves, keeping a
	// keep-alive connection's handle at one client plus its upstreams.
	client   io.Closer
	upstream []io.Closer // the upstream connections dialled for the flow
}

func (r *flowRegistry) begin(scope db.TargetScopeRef) flowToken {
	r.mu.Lock()
	defer r.mu.Unlock()
	return flowToken{scope: scope, epoch: r.epoch[scope], global: r.global}
}

// register adds a handle for an admission decided since tok, by what by
// says. client is closed with the flow (nil: none).
func (r *flowRegistry) register(tok flowToken, kind, dest string, by AdmittedBy, client io.Closer) *flowHandle {
	h := &flowHandle{reg: r, info: FlowInfo{Scope: tok.scope, Kind: kind, Dest: dest, OpenedAt: time.Now(),
		Admits: cloneAdmits([]AdmittedBy{by})}, client: client}
	r.mu.Lock()
	if r.epoch[tok.scope] != tok.epoch || r.global != tok.global {
		r.mu.Unlock()
		// Refused like any refusal: the listener answers the client.
		h.revoked, h.done, h.client = "the scope's flows were revoked while the connection was being decided", true, nil
		return h
	}
	if r.byScope == nil {
		r.byScope = map[db.TargetScopeRef]map[*flowHandle]struct{}{}
	}
	m := r.byScope[tok.scope]
	if m == nil {
		m = map[*flowHandle]struct{}{}
		r.byScope[tok.scope] = m
	}
	m[h] = struct{}{}
	r.mu.Unlock()
	return h
}

func (r *flowRegistry) remove(h *flowHandle) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m := r.byScope[h.info.Scope]; m != nil {
		delete(m, h)
		if len(m) == 0 {
			delete(r.byScope, h.info.Scope)
		}
	}
}

// revokeWhere revokes the handles of scope that match (nil: all) and bumps
// the scope's epoch, so decisions in flight are revoked too (also those a
// predicate would not match: fail closed, the client opens a new
// connection). It returns the number of handles revoked.
func (r *flowRegistry) revokeWhere(scope db.TargetScopeRef, match func(FlowInfo) bool, reason string) int {
	return r.revoke(&scope, match, reason)
}

// revokeAll is revokeWhere across every scope; it bumps the global epoch.
func (r *flowRegistry) revokeAll(match func(FlowInfo) bool, reason string) int {
	return r.revoke(nil, match, reason)
}

// revoke revokes the handles of scope (nil: every scope) that match.
func (r *flowRegistry) revoke(scope *db.TargetScopeRef, match func(FlowInfo) bool, reason string) int {
	r.mu.Lock()
	r.bumpLocked(scope)
	return r.revokeLocked(scope, match, reason)
}

// bumpLocked bumps the epoch of scope (nil: the global one). r.mu is held.
func (r *flowRegistry) bumpLocked(scope *db.TargetScopeRef) {
	if scope != nil {
		if r.epoch == nil {
			r.epoch = map[db.TargetScopeRef]uint64{}
		}
		r.epoch[*scope]++
	} else {
		r.global++
	}
}

// revokeLocked revokes the matching handles of scope (nil: every scope); it
// is called with r.mu held and releases it.
func (r *flowRegistry) revokeLocked(scope *db.TargetScopeRef, match func(FlowInfo) bool, reason string) int {
	var hs []*flowHandle
	for s, m := range r.byScope {
		if scope != nil && s != *scope {
			continue
		}
		for h := range m {
			if match == nil || match(h.info.clone()) {
				hs = append(hs, h)
				delete(m, h)
			}
		}
		if len(m) == 0 {
			delete(r.byScope, s)
		}
	}
	r.mu.Unlock()
	for _, h := range hs {
		h.mu.Lock()
		h.revoked, h.done = reason, true
		h.mu.Unlock()
		h.closeAll()
	}
	return len(hs)
}

// invalidateAndClose ends every admission of every scope, in the order the
// owner set for isolation turned off (design 5.7.1): first every admission
// is invalidated (the global epoch is bumped and every handle is marked
// revoked, so no pending admission dials from then on and a decision in
// flight is refused), then the registered connections are closed. It
// returns the number of flows ended.
func (r *flowRegistry) invalidateAndClose(reason string) int {
	r.mu.Lock()
	r.global++
	var hs []*flowHandle
	for s, m := range r.byScope {
		for h := range m {
			hs = append(hs, h)
		}
		delete(r.byScope, s)
	}
	between := r.betweenPhases
	r.mu.Unlock()
	for _, h := range hs {
		h.mu.Lock()
		h.revoked, h.done = reason, true
		h.mu.Unlock()
	}
	if between != nil {
		between()
	}
	for _, h := range hs {
		h.closeAll()
	}
	return len(hs)
}

// scopedAdmit is one decision of a scope's flows, as a re-check sees it.
type scopedAdmit struct {
	scope db.TargetScopeRef
	by    AdmittedBy
}

// recheck decides again every decision the flows of scope (nil: every
// scope) hold and revokes the flows holding one that check refuses
// (check reports whether it is still admitted). check runs without the
// registry lock, so it may query the gate's stores.
//
// The epoch is bumped first: a decision in flight (taken before the change
// that caused the re-check) is refused at its registration; one that begins
// later sees the change. The re-check is per decision, not per flow: a flow
// that adopted a refused decision meanwhile (keep-alive) is revoked too.
func (r *flowRegistry) recheck(scope *db.TargetScopeRef, check func(db.TargetScopeRef, AdmittedBy) bool, reason string) int {
	r.mu.Lock()
	r.bumpLocked(scope)
	var todo []scopedAdmit
	for s, m := range r.byScope {
		if scope != nil && s != *scope {
			continue
		}
		for h := range m {
		next:
			for _, a := range h.info.Admits {
				for _, d := range todo {
					if d.scope == s && d.by.equal(a) {
						continue next
					}
				}
				todo = append(todo, scopedAdmit{s, cloneAdmits([]AdmittedBy{a})[0]})
			}
		}
	}
	r.mu.Unlock()
	var refused []scopedAdmit
	for _, d := range todo {
		if !check(d.scope, d.by) {
			refused = append(refused, d)
		}
	}
	if len(refused) == 0 {
		return 0
	}
	r.mu.Lock()
	return r.revokeLocked(scope, func(fi FlowInfo) bool {
		for _, d := range refused {
			if d.scope == fi.Scope && fi.AdmittedWhere(d.by.equal) {
				return true
			}
		}
		return false
	}, reason)
}

func (r *flowRegistry) list(scope db.TargetScopeRef) []FlowInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]FlowInfo, 0, len(r.byScope[scope]))
	for h := range r.byScope[scope] {
		out = append(out, h.info.clone())
	}
	return out
}

func (r *flowRegistry) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, m := range r.byScope {
		n += len(m)
	}
	return n
}

func (h *flowHandle) closeAll() {
	h.mu.Lock()
	cs, client := h.upstream, h.client
	h.upstream, h.client = nil, nil
	h.mu.Unlock()
	for _, c := range cs {
		_ = c.Close()
	}
	if client != nil {
		_ = client.Close()
	}
}

// errFlow is the refusal of a revoked or ended handle; nil while it is live.
func (h *flowHandle) errFlow() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.revoked != "":
		return intercept.NewTargetRefusal(intercept.TargetGateUnavailable, h.info.Dest,
			"the admission of this connection was revoked ("+h.revoked+")")
	case h.done:
		return intercept.NewTargetRefusal(intercept.TargetGateUnavailable, h.info.Dest,
			"the connection this admission belonged to has ended")
	}
	return nil
}

// live reports whether h is registered and not revoked.
func (h *flowHandle) live() bool { return h != nil && h.errFlow() == nil }

// attach adds c to the flow; a revoked or ended flow closes c and refuses.
func (h *flowHandle) attach(c io.Closer) error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	if !h.done {
		h.upstream = append(h.upstream, c)
		h.mu.Unlock()
		return nil
	}
	h.mu.Unlock()
	_ = c.Close()
	return h.errFlow()
}

// release ends a flow normally: it leaves the registry; nothing is closed
// (its owner closes its connections).
func (h *flowHandle) release() {
	if h == nil {
		return
	}
	h.mu.Lock()
	if h.done {
		h.mu.Unlock()
		return
	}
	h.done = true
	h.upstream, h.client = nil, nil
	h.mu.Unlock()
	h.reg.remove(h)
}

// adopt takes over the upstream connections of old (an earlier admission of
// the same client connection and destination, whose upstream connection a
// keep-alive request reuses) and ends old. A dial old still makes is refused.
// old's client is not transferred: it is the same client connection h
// already holds, so a long keep-alive keeps one client and its upstreams
// instead of a list that grows with every request. h also takes over what
// admitted old (FlowInfo.Admits): the reused upstream connection was dialled
// for old's decision (its pin and addresses), so a revocation that matches
// that decision closes h.
//
// old leaves the registry and its decisions join h's in one step under the
// registry lock, so a revocation sees them on one of the two; an old already
// revoked or released (not in the registry) hands nothing over.
func (h *flowHandle) adopt(old *flowHandle) {
	r := old.reg
	r.mu.Lock()
	m := r.byScope[old.info.Scope]
	if _, ok := m[old]; !ok {
		r.mu.Unlock()
		return
	}
	delete(m, old)
	if len(m) == 0 {
		delete(r.byScope, old.info.Scope)
	}
	h.info.Admits = mergeAdmits(h.info.Admits, old.info.Admits)
	r.mu.Unlock()
	old.mu.Lock()
	cs := old.upstream
	old.upstream, old.client, old.done = nil, nil, true
	old.mu.Unlock()
	for _, c := range cs {
		_ = h.attach(c)
	}
}

// closerFunc adapts a func to io.Closer.
type closerFunc func()

func (f closerFunc) Close() error { f(); return nil }

// track gives a an admission handle h: its Dial and UDP4 refuse once h is
// revoked or released, and each connection it dials is attached to h.
func track(a Admission, h *flowHandle) Admission {
	a.handle = h
	if dial := a.Dial; dial != nil {
		a.Dial = func(ctx context.Context, network string) (net.Conn, error) {
			if err := h.errFlow(); err != nil {
				return nil, err
			}
			c, err := dial(ctx, network)
			if err != nil {
				return nil, err
			}
			if err := h.attach(c); err != nil {
				return nil, err
			}
			return c, nil
		}
	}
	if udp := a.UDP4; udp != nil {
		a.UDP4 = func() (*net.UDPAddr, error) {
			if err := h.errFlow(); err != nil {
				return nil, err
			}
			return udp()
		}
	}
	return a
}

// RevokeScope closes every registered flow of scope (open, or admitted and
// not dialled yet: its dial is refused) and every decision of it in flight.
// It returns the number of flows closed.
func (t *Traffic) RevokeScope(scope db.TargetScopeRef, reason string) int {
	return t.RevokeWhere(scope, nil, reason)
}

// RevokeWhere closes the flows of scope that match (nil: all), as
// RevokeScope. Each close is logged with reason (the event that caused it).
func (t *Traffic) RevokeWhere(scope db.TargetScopeRef, match func(FlowInfo) bool, reason string) int {
	if t == nil {
		return 0
	}
	n := t.flows.revokeWhere(scope, match, reason)
	if n > 0 {
		slog.Info("[traffic] closed admitted flows", "task_id", scope.TaskID, "conversation_id", scope.ConversationID, "flows", n, "reason", reason)
	}
	return n
}

// RevokeAllWhere closes the flows of every scope that match (nil: all), as
// RevokeWhere; decisions of any scope in flight are refused. For a change
// that applies to every scope (a stored exemption or a recon source
// removed).
func (t *Traffic) RevokeAllWhere(match func(FlowInfo) bool, reason string) int {
	if t == nil {
		return 0
	}
	n := t.flows.revokeAll(match, reason)
	if n > 0 {
		slog.Info("[traffic] closed admitted flows of every scope", "flows", n, "reason", reason)
	}
	return n
}

// Rechecker is implemented by a Gate that can decide again, without side
// effects (nothing resolved, logged or requested), whether a decision it
// took for scope would still be admitted under the current policy: nil if
// so.
type Rechecker interface {
	Recheck(ctx context.Context, scope db.TargetScopeRef, a AdmittedBy) error
}

// RecheckScope decides again, with the installed gate, every flow of scope
// (open or admitted and not dialled yet) and closes those it no longer
// admits; decisions of the scope in flight are refused. For a change that
// can narrow what the scope may reach (a block rule of its own, its target
// gate turned on). Without a gate that can re-check, every flow of the scope
// is closed (fail closed). It returns the number of flows closed.
func (t *Traffic) RecheckScope(scope db.TargetScopeRef, reason string) int {
	return t.recheck(&scope, reason)
}

// RecheckAll is RecheckScope for every scope (a global block rule).
func (t *Traffic) RecheckAll(reason string) int {
	return t.recheck(nil, reason)
}

// recheckTimeout bounds the re-check of one decision.
const recheckTimeout = 10 * time.Second

func (t *Traffic) recheck(scope *db.TargetScopeRef, reason string) int {
	if t == nil {
		return 0
	}
	rc, _ := t.currentGate().(Rechecker)
	n := t.flows.recheck(scope, func(s db.TargetScopeRef, a AdmittedBy) bool {
		if rc == nil {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), recheckTimeout)
		defer cancel()
		err := rc.Recheck(ctx, s, a)
		if err != nil {
			slog.Info("[traffic] admitted flow refused on re-check", "task_id", s.TaskID, "conversation_id", s.ConversationID,
				"dest", net.JoinHostPort(a.Host, strconv.Itoa(a.Port)), "err", err)
		}
		return err == nil
	}, reason)
	if n > 0 {
		slog.Info("[traffic] closed admitted flows the gate no longer admits", "flows", n, "reason", reason)
	}
	return n
}

// Flows lists the registered flows of scope.
func (t *Traffic) Flows(scope db.TargetScopeRef) []FlowInfo {
	if t == nil {
		return nil
	}
	return t.flows.list(scope)
}
