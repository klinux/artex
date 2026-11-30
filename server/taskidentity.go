package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
)

// Per-task executor identities, docs/design/task-egress-isolation.md: the flag,
// the persisted layout, and a uid per task and conversation recorded in
// exec_identities (P1a). With the per-task layout (P1b, tasklayout*.go) every
// spawn site and the file tools read the identity through Manager.TaskIdentity
// (design 5.2).

// Capabilities of this build, read by execid.PlanStartup.
const (
	// The shared -> per-task layout migration (design 5.3, ApplyTaskLayout).
	layoutMigrationAvailable = true
	// Every enforcing piece exists: per-task spawning (P1), the proxy gate
	// (P2b, taskGate), the connection registry (P2c), the per-uid firewall
	// (P3a), the DNS stub (P3b), the direct-flow teardown (P3c) and the SOCKS5
	// UDP owner checks (P3d, P3a relay binding); the pre-`on` checklist of the
	// design is complete. An explicit ARTEX_TASK_ISOLATION=on is therefore
	// accepted. The default stays off (execid.ParseMode); flipping it is the
	// last step of P4, after the real-tools matrix and the rollback drill.
	isolationEnforcementAvailable = true
)

// TaskIsolation is the start-up state of per-task isolation.
type TaskIsolation struct {
	Mode   execid.Mode
	Layout execid.Layout
	// Identities reports whether tasks and conversations get their own uid.
	Identities bool
	// MigrationDeferred: the mode asks for the per-task layout, which this build
	// cannot migrate to yet; identities are recorded but not applied.
	MigrationDeferred bool
	// Migrate: the stored layout is shared and the mode asks for per-task.
	// ApplyTaskLayout migrates the directories and then persists the layout.
	Migrate bool
	Range   execid.UIDRange
	Epoch   execid.Epoch
}

// String renders the state for the start-up log.
func (t TaskIsolation) String() string {
	s := fmt.Sprintf("mode=%s layout=%s identities=%t", t.Mode, t.Layout, t.Identities)
	if t.Identities {
		s += fmt.Sprintf(" uid_range=%s epoch=%s", t.Range, t.Epoch)
	}
	if t.MigrationDeferred {
		s += " layout_migration=deferred"
	}
	if t.Migrate {
		s += " layout_migration=pending"
	}
	return s
}

// TaskIsolationOptions are the raw inputs of ResolveTaskIsolation.
type TaskIsolationOptions struct {
	Mode     string // ARTEX_TASK_ISOLATION
	UIDRange string // ARTEX_TASK_UID_RANGE
	Priv     ExecPrivilege
	// Sweeper, when set, sweeps the uids released in earlier epochs during the
	// resolution (tests). nil leaves the sweep to StartIdentityMaintenance.
	Sweeper execid.Sweeper
	// Epoch overrides execid.CurrentEpoch (tests).
	Epoch execid.Epoch
}

// ResolveTaskIsolation reads the flag and the persisted layout, applies the
// transition rules of design 5.11, and, when identities are on, validates the
// uid range against the legacy executor ids and the stored allocations, and
// quarantines the releases a previous server left unfinished. Every error means
// the server must not start.
//
// With the flag off and the shared layout it only reads the layout setting.
func ResolveTaskIsolation(ctx context.Context, pg *pgdb.DB, o TaskIsolationOptions) (TaskIsolation, error) {
	mode, err := execid.ParseMode(o.Mode)
	if err != nil {
		return TaskIsolation{}, err
	}
	stored, err := pg.ExecLayout()
	if err != nil {
		return TaskIsolation{}, fmt.Errorf("read the exec layout setting: %w", err)
	}
	plan, err := execid.PlanStartup(execid.StartupInput{
		Mode:                 mode,
		Stored:               stored,
		ExecDropEnabled:      o.Priv.Enabled,
		MigrationAvailable:   layoutMigrationAvailable,
		EnforcementAvailable: isolationEnforcementAvailable,
	})
	if err != nil {
		return TaskIsolation{}, err
	}
	iso := TaskIsolation{Mode: plan.Mode, Layout: plan.Layout, Identities: plan.Identities, MigrationDeferred: plan.MigrationDeferred, Migrate: plan.Migrate}
	if !iso.Identities {
		return iso, nil
	}
	if iso.Range, err = execid.ParseUIDRange(o.UIDRange); err != nil {
		return TaskIsolation{}, err
	}
	if err := iso.Range.Validate(o.Priv.UID, o.Priv.GID); err != nil {
		return TaskIsolation{}, err
	}
	iso.Epoch = o.Epoch
	if iso.Epoch == "" {
		if iso.Epoch, err = execid.CurrentEpoch(); err != nil {
			return TaskIsolation{}, err
		}
	}
	// Every retained uid (active, draining, quarantined: each may still have
	// processes and files) must stay inside the range the firewall polices.
	outside, err := pg.RetainedExecIdentitiesOutside(ctx, iso.Range.Low, iso.Range.High)
	if err != nil {
		return TaskIsolation{}, fmt.Errorf("read exec identities: %w", err)
	}
	if len(outside) > 0 {
		var list []string
		for i, r := range outside {
			if i == 5 {
				list = append(list, fmt.Sprintf("and %d more", len(outside)-i))
				break
			}
			list = append(list, fmt.Sprintf("%d (%s)", r.UID, r.State))
		}
		return TaskIsolation{}, fmt.Errorf("task isolation: %d retained executor uid(s) lie outside %s=%s: %s; a range must keep every uid that is active, draining or quarantined", len(outside), execid.EnvUIDRange, iso.Range, strings.Join(list, ", "))
	}
	// A draining row is a release the previous server did not finish: none runs
	// before this start completes, so it is quarantined and retried
	// (RunIdentityMaintenance) like any other failed release.
	stale, err := pg.QuarantineStaleDrainingIdentities(ctx, "the server stopped before the release finished")
	if err != nil {
		return TaskIsolation{}, fmt.Errorf("quarantine unfinished exec identity releases: %w", err)
	}
	if len(stale) > 0 {
		log.Printf("[isolation] %d executor uid release(s) unfinished by the previous server quarantined, retried after the layout: %v", len(stale), stale)
	}
	// The sweep of uids released in earlier epochs runs in the background after
	// the layout (StartIdentityMaintenance); o.Sweeper runs it here (tests).
	if o.Sweeper != nil {
		if err := sweepReleasedIdentities(ctx, pg, iso.Epoch, o.Sweeper); err != nil {
			return TaskIsolation{}, err
		}
	}
	return iso, nil
}

// sweepReleasedIdentities turns the uids released in earlier epochs that the
// sweeper proves clean into free ones. It runs before any agent process. A
// sweep error leaves the uid released (not reused) and is only logged.
func sweepReleasedIdentities(ctx context.Context, pg *pgdb.DB, epoch execid.Epoch, sw execid.Sweeper) error {
	cands, err := pg.ReleasedExecIdentitiesBefore(ctx, string(epoch))
	if err != nil {
		return fmt.Errorf("read released exec identities: %w", err)
	}
	if len(cands) == 0 {
		return nil
	}
	clean, err := sw.Sweep(ctx, cands)
	if err != nil {
		log.Printf("[isolation] start-up sweep failed, %d released uid(s) stay released: %v", len(cands), err)
		return nil
	}
	freed := 0
	for _, uid := range cands {
		if !clean[uid] {
			continue
		}
		ok, err := pg.MarkExecIdentityFree(ctx, uid, string(epoch))
		if err != nil {
			return fmt.Errorf("mark uid %d free: %w", uid, err)
		}
		if ok {
			freed++
		}
	}
	if len(cands) > 0 {
		log.Printf("[isolation] start-up sweep: %d uid(s) released in earlier epochs, %d proven clean and freed", len(cands), freed)
	}
	return nil
}

// taskIdentities is the Manager's registry of scope identities.
type taskIdentities struct {
	iso TaskIsolation
	pg  *pgdb.DB
	// mu guards cache and releasing.
	mu sync.Mutex
	// cache holds active uids only. A scope leaves it when its release begins.
	cache map[pgdb.TargetScopeRef]execid.Identity
	// byUID is the reverse of cache, for the traffic attribution
	// (scopeOfUID). An entry counts only while cache agrees with it.
	byUID map[uint32]pgdb.TargetScopeRef
	// unattributed caches, briefly, the uids scopeOfUID found no active
	// identity for (a burst of connections of such a uid costs one query).
	unattributed map[uint32]unattributedUID
	// releasing holds the scopes whose release runs in this process (design
	// 5.1, "P1c status"), with its reason: no lookup or allocation hands them a
	// uid, also before the database row is draining and for a scope without a
	// row.
	releasing map[pgdb.TargetScopeRef]string
	// layout is the per-task layout, set by ApplyTaskLayout; nil with the shared
	// layout (identities are then only recorded).
	layout *taskLayout
	// adopting holds the scopes whose fresh uid still has to take over the
	// scope's directories (a failed adoption is retried at the next lookup).
	adopting sync.Map // pgdb.TargetScopeRef -> struct{}
	// releases counts the release pipelines running in the background.
	releases sync.WaitGroup
	// release holds the platform steps of a release and the start-up sweep
	// (tests replace parts of it).
	release releaseSteps
}

// cached returns the scope's cached active uid; refused is set (with the reason)
// while the scope's release runs.
func (r *taskIdentities) cached(scope pgdb.TargetScopeRef) (id execid.Identity, ok bool, refused string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if why, busy := r.releasing[scope]; busy {
		return execid.Identity{}, false, why
	}
	id, ok = r.cache[scope]
	return id, ok, ""
}

// isReleasing reports whether the scope's release runs in this process.
func (r *taskIdentities) isReleasing(scope pgdb.TargetScopeRef) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, busy := r.releasing[scope]
	return busy
}

// remember caches an active uid read from the database, unless the scope's
// release began meanwhile (then the uid must not be used: ok=false).
func (r *taskIdentities) remember(scope pgdb.TargetScopeRef, id execid.Identity) (refused string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if why, busy := r.releasing[scope]; busy {
		return why, false
	}
	if r.cache == nil {
		r.cache = map[pgdb.TargetScopeRef]execid.Identity{}
	}
	r.cache[scope] = id
	if r.byUID == nil {
		r.byUID = map[uint32]pgdb.TargetScopeRef{}
	}
	r.byUID[id.UID] = scope
	delete(r.unattributed, id.UID)
	return "", true
}

// unattributedUID is a negative entry of scopeOfUID.
type unattributedUID struct {
	why   string
	until time.Time
}

// unattributedTTL bounds how long a uid without an active identity stays
// cached as such. A uid allocated meanwhile clears it (remember).
const unattributedTTL = 5 * time.Second

// scopeOfUID returns the task or conversation an active uid serves (design
// 5.7). Only an active identity maps to a scope: a uid whose release runs in
// this process, a draining, quarantined, released or free uid, and a uid
// with no row are unattributed (why says which). err is a failed lookup:
// the caller must treat the owner as unknown.
func (r *taskIdentities) scopeOfUID(ctx context.Context, uid uint32) (scope pgdb.TargetScopeRef, ok bool, why string, err error) {
	now := time.Now()
	r.mu.Lock()
	if s, hit := r.byUID[uid]; hit {
		if id, cached := r.cache[s]; cached && id.UID == uid {
			if _, busy := r.releasing[s]; !busy {
				r.mu.Unlock()
				return s, true, "", nil
			}
		}
		delete(r.byUID, uid)
	}
	if n, hit := r.unattributed[uid]; hit && now.Before(n.until) {
		r.mu.Unlock()
		return pgdb.TargetScopeRef{}, false, n.why, nil
	}
	r.mu.Unlock()

	row, found, err := r.pg.ExecIdentityByUID(ctx, uid)
	if err != nil {
		return pgdb.TargetScopeRef{}, false, "", err
	}
	switch {
	case !found:
		why = "no identity"
	case row.State != "active":
		why = "identity " + row.State
	default:
		s := row.Scope()
		refused, cached := r.remember(s, execid.IdentityFor(uid))
		if cached {
			return s, true, "", nil
		}
		why = "release running: " + refused
	}
	r.mu.Lock()
	if r.unattributed == nil {
		r.unattributed = map[uint32]unattributedUID{}
	}
	if len(r.unattributed) > 4096 {
		clear(r.unattributed)
	}
	r.unattributed[uid] = unattributedUID{why: why, until: now.Add(unattributedTTL)}
	r.mu.Unlock()
	return pgdb.TargetScopeRef{}, false, why, nil
}

// startReleasing marks the scope's release as running in this process and drops
// its cached uid. It fails when a release of the scope already runs here.
func (r *taskIdentities) startReleasing(scope pgdb.TargetScopeRef, why string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if prev, busy := r.releasing[scope]; busy {
		return fmt.Errorf("%s: %w (%s)", scopeLabel(scope), pgdb.ErrExecIdentityDraining, prev)
	}
	if r.releasing == nil {
		r.releasing = map[pgdb.TargetScopeRef]string{}
	}
	r.releasing[scope] = why
	r.forgetLocked(scope)
	return nil
}

// forgetLocked drops the scope's cached uid, both ways. r.mu must be held.
func (r *taskIdentities) forgetLocked(scope pgdb.TargetScopeRef) {
	if id, ok := r.cache[scope]; ok && r.byUID[id.UID] == scope {
		delete(r.byUID, id.UID)
	}
	delete(r.cache, scope)
}

func (r *taskIdentities) stopReleasing(scope pgdb.TargetScopeRef) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.releasing, scope)
	r.forgetLocked(scope)
}

// SetTaskIsolation installs the start-up result of ResolveTaskIsolation. It must
// run before any task or conversation starts. Without it identities are off.
func (m *Manager) SetTaskIsolation(iso TaskIsolation) {
	m.identities = &taskIdentities{iso: iso, pg: m.pg, release: defaultReleaseSteps()}
}

// TaskIsolation returns the start-up state; the zero value means off/shared.
func (m *Manager) TaskIsolation() TaskIsolation {
	if m.identities == nil {
		return TaskIsolation{Mode: execid.ModeOff, Layout: execid.LayoutShared}
	}
	return m.identities.iso
}

// TaskIdentitiesEnabled reports whether every task and conversation runs under
// its own uid. When true, a spawn site that gets ok=false from TaskIdentity must
// refuse to start the process (fail closed); when false, every agent process
// keeps the legacy executor identity.
func (m *Manager) TaskIdentitiesEnabled() bool {
	return m.identities != nil && m.identities.iso.Identities
}

// TaskIdentity returns the uid/gid of the scope's agent processes. It never
// allocates: ok is false when identities are off, the scope has no uid yet, or
// the lookup failed. Scopes reach a uid through EnsureTaskIdentity when their
// run is admitted.
func (m *Manager) TaskIdentity(scope pgdb.TargetScopeRef) (execid.Identity, bool) {
	id, ok := m.taskIdentity(scope)
	if !ok {
		return id, false
	}
	// No process of a uid the firewall cannot confine (`on`, design 5.10).
	if err := m.firewallSpawnCheck(id.UID); err != nil {
		log.Printf("[isolation] %s: %v", scopeLabel(scope), err)
		return execid.Identity{}, false
	}
	return id, true
}

func (m *Manager) taskIdentity(scope pgdb.TargetScopeRef) (execid.Identity, bool) {
	r := m.identities
	if r == nil || !r.iso.Identities {
		return execid.Identity{}, false
	}
	if id, ok, refused := r.cached(scope); ok || refused != "" {
		return id, ok
	}
	uid, ok, err := r.pg.ExecIdentityForScope(context.Background(), scope)
	if err != nil {
		log.Printf("[isolation] look up the identity of %s: %v", scopeLabel(scope), err)
		return execid.Identity{}, false
	}
	if !ok {
		return execid.Identity{}, false
	}
	id := execid.IdentityFor(uid)
	if _, ok := r.remember(scope, id); !ok {
		return execid.Identity{}, false
	}
	return id, true
}

// EnsureTaskIdentity gives the scope its uid, allocating one on first use. With
// identities off it returns ok=false and no error, and nothing is stored: the
// scope runs as the legacy executor. An error (range exhausted, database) means
// the scope's run must not start.
func (m *Manager) EnsureTaskIdentity(ctx context.Context, scope pgdb.TargetScopeRef) (execid.Identity, bool, error) {
	r := m.identities
	if r == nil || !r.iso.Identities {
		return execid.Identity{}, false, nil
	}
	if id, ok, refused := r.cached(scope); ok {
		if err := m.firewallEnsure(ctx, scope, id.UID); err != nil {
			return execid.Identity{}, false, err
		}
		return id, true, nil
	} else if refused != "" {
		return execid.Identity{}, false, fmt.Errorf("%s cannot start: %w (%s)", scopeLabel(scope), pgdb.ErrExecIdentityDraining, refused)
	}
	uid, fresh, err := r.pg.AllocateExecIdentity(ctx, scope, r.iso.Range.Low, r.iso.Range.High, string(r.iso.Epoch))
	if err == nil && r.layout != nil {
		// A fresh uid takes over what the scope already has on disk: a task run
		// again after its uid was released, an archive restore, or a closed task
		// the layout migration left root-only (design 5.1, 5.3).
		if fresh {
			r.adopting.Store(scope, struct{}{})
		}
		if _, pending := r.adopting.Load(scope); pending {
			if aerr := r.layout.adoptScope(scope, execid.IdentityFor(uid)); aerr != nil {
				return execid.Identity{}, false, fmt.Errorf("%s cannot start: give its directories to executor uid %d: %w", scopeLabel(scope), uid, aerr)
			}
			r.adopting.Delete(scope)
		}
	}
	if err != nil {
		if errors.Is(err, pgdb.ErrExecIdentityExhausted) {
			return execid.Identity{}, false, fmt.Errorf("%s cannot start: %w", scopeLabel(scope), err)
		}
		if errors.Is(err, pgdb.ErrExecIdentityNoScope) {
			return execid.Identity{}, false, fmt.Errorf("%s cannot start: %w", scopeLabel(scope), err)
		}
		// A scope whose uid is being released or is quarantined is refused: it
		// gets neither that uid nor a new one until the release completes.
		if errors.Is(err, pgdb.ErrExecIdentityDraining) || errors.Is(err, pgdb.ErrExecIdentityQuarantined) {
			return execid.Identity{}, false, fmt.Errorf("%s cannot start: %w", scopeLabel(scope), err)
		}
		return execid.Identity{}, false, fmt.Errorf("%s cannot start: allocate an executor uid: %w", scopeLabel(scope), err)
	}
	id := execid.IdentityFor(uid)
	if refused, ok := r.remember(scope, id); !ok {
		// The release began after the allocation; it drains this uid.
		return execid.Identity{}, false, fmt.Errorf("%s cannot start: %w (%s)", scopeLabel(scope), pgdb.ErrExecIdentityDraining, refused)
	}
	if fresh {
		log.Printf("[isolation] %s: executor uid %d allocated (mode %s, epoch %s)", scopeLabel(scope), uid, r.iso.Mode, r.iso.Epoch)
	}
	// The uid's chain and sets exist before its first process (design 5.4);
	// in `on` a uid the firewall cannot take refuses the scope's run.
	if err := m.firewallEnsure(ctx, scope, uid); err != nil {
		return execid.Identity{}, false, err
	}
	return id, true, nil
}

// ensureTaskIdentity is EnsureTaskIdentity for a task id as the engine stores it.
// The task must be a live one of this Manager (admission, the engine, task chat
// run only those): a forgotten task (deleted, archived) gets no uid, even through
// a stale handle. AllocateExecIdentity checks the task row on top of that.
func (m *Manager) ensureTaskIdentity(ctx context.Context, taskID string) error {
	if !m.TaskIdentitiesEnabled() {
		return nil
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return fmt.Errorf("task %q cannot start: no numeric id for its executor identity", taskID)
	}
	if _, ok := m.Task(taskID); !ok {
		return fmt.Errorf("task %s cannot start: it is not a live task", taskID)
	}
	_, _, err = m.EnsureTaskIdentity(ctx, pgdb.TargetScopeRef{TaskID: id})
	return err
}

func scopeLabel(s pgdb.TargetScopeRef) string {
	if s.TaskID > 0 {
		return fmt.Sprintf("task %d", s.TaskID)
	}
	return fmt.Sprintf("conversation %d", s.ConversationID)
}
