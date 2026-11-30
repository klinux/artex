package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
)

// Release of a scope's executor uid, P1c of docs/design/task-egress-isolation.md
// (section 5.1, "P1c status" in 5.11). The order is fixed:
//
//  1. the uid is marked draining before any teardown (beginScopeRelease); from
//     then on no lookup, allocation or admission hands the scope a uid;
//  2. the scope's agent work is stopped and joined (the caller: cancel the
//     task or conversation run and wait for its goroutines and processes);
//  3. the uid's processes are reaped and the kernel checked to hold none;
//  4. its SysV IPC objects and POSIX message queues are removed (as the uid),
//     then checked gone;
//  5. its files: per-uid directories of the data directory removed, the
//     scope's directories made root-only, every other inode of the uid in
//     every writable mount removed, and nothing of it may be left;
//  6. only then the uid is released.
//
// A failure at any step leaves the uid quarantined with the step and its error
// as the reason, bound to its scope (which stays refused), logged and listed by
// GET /api/isolation/identities. It is retried at the next start or by an
// operator (POST /api/isolation/identities/{uid}/retry).

// Release step names, the prefix of a quarantine reason.
const (
	releaseStepStop    = "stop"
	releaseStepNetwork = "network"
	releaseStepReap    = "reap"
	releaseStepIPC     = "ipc"
	releaseStepFiles   = "files"
	releaseStepRecord  = "record"
)

// releaseSteps are the platform steps of a release and of the start-up sweep
// (defaultReleaseSteps, tasklayout_unix.go). Tests replace parts of them.
type releaseSteps struct {
	reap  func(uid uint32) error
	ipc   func(ctx context.Context, uid uint32) error
	files func(ctx context.Context, l *taskLayout, scope pgdb.TargetScopeRef, uid uint32) error
	// sweeper proves released uids of earlier epochs clean (start-up).
	sweeper execid.Sweeper
	// fault, when set, runs before each step; an error fails that step (tests).
	fault func(step string, uid uint32) error
	// withoutLayout runs the steps without a per-task layout (tests with fake
	// steps, which cannot chown).
	withoutLayout bool
}

func (st releaseSteps) run(step string, uid uint32, fn func() error) error {
	if st.fault != nil {
		if err := st.fault(step, uid); err != nil {
			return err
		}
	}
	return fn()
}

// scopeRelease is one release in progress, from beginScopeRelease to finish or
// abort. The zero value (identities off) does nothing.
type scopeRelease struct {
	m     *Manager
	scope pgdb.TargetScopeRef
	why   string
	// uid is the uid marked draining; 0 when the scope held none.
	uid uint32
}

// beginScopeRelease is step 1: it must run before any teardown of the scope.
// It refuses the scope in this process (lookups, allocations), then marks its
// uid draining in the database. On error nothing was changed and the caller must
// not tear the scope down.
func (m *Manager) beginScopeRelease(ctx context.Context, scope pgdb.TargetScopeRef, why string) (*scopeRelease, error) {
	r := m.identities
	if r == nil || !r.iso.Identities {
		m.revokeScopeFlows(scope, why)
		return &scopeRelease{}, nil
	}
	if err := r.startReleasing(scope, why); err != nil {
		return nil, err
	}
	uid, ok, err := r.pg.BeginExecIdentityRelease(ctx, scope, why)
	if err != nil {
		r.stopReleasing(scope)
		return nil, fmt.Errorf("%s: begin the release of its executor uid: %w", scopeLabel(scope), err)
	}
	rel := &scopeRelease{m: m, scope: scope, why: why}
	if ok {
		rel.uid = uid
		log.Printf("[isolation] %s: executor uid %d draining (%s)", scopeLabel(scope), uid, why)
		// Close its network first (step 1 of the release, design 5.1):
		// a failure here is retried, and quarantines, in releaseDrainingUID.
		if err := m.firewallRemove(ctx, uid); err != nil {
			log.Printf("[isolation] %s: %v (retried before the reap)", scopeLabel(scope), err)
		}
	}
	// Draining: the scope's admitted flows are closed (5.7.1), before its
	// work is stopped and its uid reaped.
	m.revokeScopeFlows(scope, why)
	return rel, nil
}

// abort ends a release whose teardown failed (step 2): the uid is quarantined
// with cause. The scope stays refused through its quarantined row.
func (rel *scopeRelease) abort(cause error) {
	if rel == nil || rel.m == nil {
		return
	}
	r := rel.m.identities
	defer r.stopReleasing(rel.scope)
	if rel.uid == 0 {
		return
	}
	_ = rel.m.quarantine(context.Background(), rel.scope, rel.uid, releaseStepStop, cause)
}

// finish runs steps 3 to 6 once the scope's work is stopped and joined.
func (rel *scopeRelease) finish(ctx context.Context) error {
	if rel == nil || rel.m == nil {
		return nil
	}
	r := rel.m.identities
	defer r.stopReleasing(rel.scope)
	uid := rel.uid
	if uid == 0 {
		// The scope had no uid when the release began; one allocated in the
		// window before this process refused the scope is drained now.
		got, ok, err := r.pg.BeginExecIdentityRelease(ctx, rel.scope, rel.why)
		if err != nil {
			return fmt.Errorf("%s: release a late executor uid: %w", scopeLabel(rel.scope), err)
		}
		if !ok {
			return nil
		}
		uid = got
	}
	return rel.m.releaseDrainingUID(ctx, rel.scope, uid)
}

// finishAsync runs finish in the background (the delete paths: the file sweep
// walks every writable mount). The uid stays draining meanwhile.
func (rel *scopeRelease) finishAsync() {
	if rel == nil || rel.m == nil {
		return
	}
	r := rel.m.identities
	r.releases.Add(1)
	go func() {
		defer r.releases.Done()
		if err := rel.finish(context.Background()); err != nil {
			log.Printf("[isolation] %v", err)
		}
	}()
}

// waitReleases waits for the background releases (tests, shutdown).
func (m *Manager) waitReleases() {
	if m.identities != nil {
		m.identities.releases.Wait()
	}
}

// releaseScopeIdentity is a whole release: begin, stop (stop-and-join of the
// scope's work, nil when nothing of it runs in this process), then the rest.
func (m *Manager) releaseScopeIdentity(ctx context.Context, scope pgdb.TargetScopeRef, why string, stop func(context.Context) error) error {
	rel, err := m.beginScopeRelease(ctx, scope, why)
	if err != nil {
		return err
	}
	if stop != nil {
		if err := stop(ctx); err != nil {
			rel.abort(err)
			return fmt.Errorf("%s: stop its work: %w", scopeLabel(scope), err)
		}
	}
	return rel.finish(ctx)
}

// releaseDrainingUID runs steps 3 to 6 for a draining uid of scope.
func (m *Manager) releaseDrainingUID(ctx context.Context, scope pgdb.TargetScopeRef, uid uint32) error {
	r := m.identities
	st := r.release
	// Before the reap: no admitted flow of the scope outlives its uid (also
	// on a retry, which does not pass through beginScopeRelease), and its
	// direct egress is closed. A uid whose chain cannot be removed is still
	// reaped (it must not keep running with it), then quarantined.
	if err := st.run(releaseStepNetwork, uid, func() error { return m.firewallRemove(ctx, uid) }); err != nil {
		m.revokeScopeFlows(scope, "executor uid released")
		if l := r.layout; (l != nil || st.withoutLayout) && st.reap != nil {
			if rerr := st.reap(uid); rerr != nil {
				err = errors.Join(err, fmt.Errorf("reap: %w", rerr))
			}
		}
		return m.quarantine(ctx, scope, uid, releaseStepNetwork, err)
	}
	m.revokeScopeFlows(scope, "executor uid released")
	// Without the per-task layout no process ever ran as the uid (identities
	// were only recorded), so there is nothing to reap or clean.
	if l := r.layout; l != nil || st.withoutLayout {
		if err := st.run(releaseStepReap, uid, func() error { return st.reap(uid) }); err != nil {
			return m.quarantine(ctx, scope, uid, releaseStepReap, err)
		}
		if err := st.run(releaseStepIPC, uid, func() error { return st.ipc(ctx, uid) }); err != nil {
			return m.quarantine(ctx, scope, uid, releaseStepIPC, err)
		}
		if err := st.run(releaseStepFiles, uid, func() error { return st.files(ctx, l, scope, uid) }); err != nil {
			return m.quarantine(ctx, scope, uid, releaseStepFiles, err)
		}
	}
	if err := st.run(releaseStepRecord, uid, func() error {
		return r.pg.CompleteExecIdentityRelease(ctx, uid, string(r.iso.Epoch))
	}); err != nil {
		return m.quarantine(ctx, scope, uid, releaseStepRecord, err)
	}
	log.Printf("[isolation] %s: executor uid %d released (epoch %s); it is not handed out again in this container's lifetime", scopeLabel(scope), uid, r.iso.Epoch)
	return nil
}

// quarantine records a failed release step. If even that fails (the database is
// down) the row stays draining, and the next start quarantines it.
func (m *Manager) quarantine(ctx context.Context, scope pgdb.TargetScopeRef, uid uint32, step string, cause error) error {
	reason := step + ": " + cause.Error()
	err := fmt.Errorf("%s: executor uid %d quarantined: %s", scopeLabel(scope), uid, reason)
	if qerr := m.identities.pg.QuarantineExecIdentity(context.WithoutCancel(ctx), uid, reason); qerr != nil {
		err = errors.Join(err, fmt.Errorf("record the quarantine: %w", qerr))
	}
	log.Printf("[isolation] %v; the scope cannot run until a retry (next start, or POST /api/isolation/identities/%d/retry) completes the release", err, uid)
	return err
}

// retryQuarantinedIdentity drives a quarantined uid through its release again:
// quarantined -> draining, stop (nil: nothing of the scope runs in this
// process), then steps 3 to 6.
func (m *Manager) retryQuarantinedIdentity(ctx context.Context, uid uint32, who string, stop func(context.Context, pgdb.TargetScopeRef) error) error {
	r := m.identities
	if r == nil || !r.iso.Identities {
		return errors.New("per-task identities are off")
	}
	row, ok, err := r.pg.ExecIdentityByUID(ctx, uid)
	if err != nil {
		return err
	}
	if !ok || row.State != pgdb.ExecIdentityQuarantined {
		return fmt.Errorf("executor uid %d is not quarantined", uid)
	}
	scope := row.Scope()
	why := "retry (" + who + ") after: " + row.Reason
	if err := r.startReleasing(scope, why); err != nil {
		return err
	}
	defer r.stopReleasing(scope)
	if _, err := r.pg.RetryExecIdentityRelease(ctx, uid, why); err != nil {
		return err
	}
	log.Printf("[isolation] %s: executor uid %d draining again (%s)", scopeLabel(scope), uid, who)
	if stop != nil {
		if err := stop(ctx, scope); err != nil {
			return m.quarantine(ctx, scope, uid, releaseStepStop, err)
		}
	}
	return m.releaseDrainingUID(ctx, scope, uid)
}

// RunIdentityMaintenance is the start-up work on executor uids, after the layout
// is applied: every quarantined uid is retried (nothing of its scope runs: the
// scope is refused admission while quarantined; in a new epoch its processes and
// IPC objects are gone with the old container, its files are still checked),
// then the uids released in earlier epochs that the sweep proves clean become
// free. Failures are logged; the uids stay quarantined or released.
func (m *Manager) RunIdentityMaintenance(ctx context.Context) {
	r := m.identities
	if r == nil || !r.iso.Identities {
		return
	}
	rows, err := r.pg.ExecIdentitiesInState(ctx, pgdb.ExecIdentityQuarantined)
	if err != nil {
		log.Printf("[isolation] list quarantined executor uids: %v", err)
	}
	retried, released := 0, 0
	for _, row := range rows {
		retried++
		if err := m.retryQuarantinedIdentity(ctx, row.UID, "start-up", nil); err != nil {
			log.Printf("[isolation] start-up retry of executor uid %d: %v", row.UID, err)
			continue
		}
		released++
	}
	if retried > 0 {
		log.Printf("[isolation] start-up: %d quarantined executor uid(s) retried, %d released", retried, released)
	}
	sw := r.release.sweeper
	if sw == nil {
		sw = execid.NotCleanSweeper{}
	}
	if err := sweepReleasedIdentities(ctx, r.pg, r.iso.Epoch, sw); err != nil {
		log.Printf("[isolation] %v", err)
	}
}

// StartIdentityMaintenance runs RunIdentityMaintenance in the background: the
// sweep walks every writable mount, and the uids it covers are not allocatable
// until it frees them.
func StartIdentityMaintenance(ctx context.Context, m *Manager) {
	if !m.TaskIdentitiesEnabled() {
		return
	}
	go m.RunIdentityMaintenance(ctx)
}

// ExecIdentityView is one executor uid as GET /api/isolation/identities shows it.
type ExecIdentityView struct {
	UID             uint32 `json:"uid"`
	TaskID          int64  `json:"task_id,omitempty"`
	ConversationID  int64  `json:"conversation_id,omitempty"`
	State           string `json:"state"`
	Reason          string `json:"reason,omitempty"`
	AllocatedEpoch  string `json:"allocated_epoch"`
	ReleasedEpoch   string `json:"released_epoch,omitempty"`
	DrainingAt      int64  `json:"draining_at,omitempty"`
	QuarantinedAt   int64  `json:"quarantined_at,omitempty"`
	ReleasedAt      int64  `json:"released_at,omitempty"`
	ReleaseAttempts int    `json:"release_attempts"`
}

func execIdentityView(r pgdb.ExecIdentity) ExecIdentityView {
	return ExecIdentityView{UID: r.UID, TaskID: r.TaskID, ConversationID: r.ConversationID, State: r.State,
		Reason: r.Reason, AllocatedEpoch: r.AllocatedEpoch, ReleasedEpoch: r.ReleasedEpoch,
		DrainingAt: unixOrZero(r.DrainingAt), QuarantinedAt: unixOrZero(r.QuarantinedAt), ReleasedAt: unixOrZero(r.ReleasedAt),
		ReleaseAttempts: r.ReleaseAttempts}
}

// parseUIDParam parses the {uid} of a route.
func parseUIDParam(s string) (uint32, bool) {
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 || strconv.FormatUint(v, 10) != s {
		return 0, false
	}
	return uint32(v), true
}

// listExecIdentities is GET /api/isolation/identities[?state=]: every executor
// uid with its scope, state and, for a draining or quarantined one, the reason.
func (s *Server) listExecIdentities(w http.ResponseWriter, r *http.Request) {
	if !s.m.TaskIdentitiesEnabled() {
		writeJSON(w, 200, map[string]any{"enabled": false, "identities": []ExecIdentityView{}})
		return
	}
	var rows []pgdb.ExecIdentity
	var err error
	if state := r.URL.Query().Get("state"); state != "" {
		rows, err = s.m.pg.ExecIdentitiesInState(r.Context(), state)
	} else {
		rows, err = s.m.pg.ExecIdentities(r.Context())
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]ExecIdentityView, 0, len(rows))
	quarantined := 0
	for _, row := range rows {
		if row.State == pgdb.ExecIdentityQuarantined {
			quarantined++
		}
		out = append(out, execIdentityView(row))
	}
	writeJSON(w, 200, map[string]any{"enabled": true, "epoch": s.m.TaskIsolation().Epoch, "quarantined": quarantined, "identities": out})
}

// retryExecIdentity is POST /api/isolation/identities/{uid}/retry: the operator
// retries the release of a quarantined uid once the cause is fixed. The scope's
// work must be stopped (a quarantined scope cannot start anything new; an
// interrupted delete may have left a task running): otherwise the retry fails
// and the uid stays quarantined.
func (s *Server) retryExecIdentity(w http.ResponseWriter, r *http.Request) {
	uid, ok := parseUIDParam(r.PathValue("uid"))
	if !ok {
		writeErr(w, 400, "invalid uid")
		return
	}
	err := s.m.retryQuarantinedIdentity(r.Context(), uid, "operator", s.scopeStopped)
	row, _, rerr := s.m.pg.ExecIdentityByUID(r.Context(), uid)
	if err != nil {
		status := http.StatusConflict
		if rerr == nil && row.UID == 0 {
			status = http.StatusNotFound
		}
		resp := map[string]any{"error": err.Error()}
		if rerr == nil && row.UID != 0 {
			resp["identity"] = execIdentityView(row)
		}
		writeJSON(w, status, resp)
		return
	}
	writeJSON(w, 200, map[string]any{"identity": execIdentityView(row)})
}

// scopeStopped is the stop-and-join check of an operator retry: the scope's
// task or conversation work in this process must have ended.
func (s *Server) scopeStopped(ctx context.Context, scope pgdb.TargetScopeRef) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if scope.TaskID > 0 {
		id := strconv.FormatInt(scope.TaskID, 10)
		if err := s.waitTaskQuiescent(ctx, id); err != nil {
			return fmt.Errorf("task %s still has running agents: pause it, then retry", id)
		}
		return nil
	}
	if err := s.waitChatIdle(ctx, s.convBusyKey(scope.ConversationID)); err != nil {
		return fmt.Errorf("conversation %d is still running: stop it, then retry", scope.ConversationID)
	}
	return nil
}
