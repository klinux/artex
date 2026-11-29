package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"sync"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
)

// Per-task executor identities, phase P1a of docs/design/task-egress-isolation.md:
// the flag, the persisted layout, and a uid per task and conversation recorded in
// exec_identities. Nothing here changes how agent processes start: every process
// still runs as the legacy executor (ExecPrivilege). Phase P1b reads the identity
// through Manager.TaskIdentity at each spawn site (design 5.2).

// Capabilities of this build, read by execid.PlanStartup.
const (
	// TODO(P1b): the shared -> per-task layout migration (design 5.3).
	layoutMigrationAvailable = false
	// TODO(P1b-P3): per-task spawning, proxy gate and firewall; until then
	// ARTEX_TASK_ISOLATION=on is refused at start-up (design 5.10).
	isolationEnforcementAvailable = false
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
	Range             execid.UIDRange
	Epoch             execid.Epoch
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
	return s
}

// TaskIsolationOptions are the raw inputs of ResolveTaskIsolation.
type TaskIsolationOptions struct {
	Mode     string // ARTEX_TASK_ISOLATION
	UIDRange string // ARTEX_TASK_UID_RANGE
	Priv     ExecPrivilege
	// Sweeper decides whether a uid released in an earlier epoch may be reused;
	// nil is execid.NotCleanSweeper (never).
	Sweeper execid.Sweeper
	// Epoch overrides execid.CurrentEpoch (tests).
	Epoch execid.Epoch
}

// ResolveTaskIsolation reads the flag and the persisted layout, applies the
// transition rules of design 5.11, and, when identities are on, validates the
// uid range against the legacy executor ids and the stored allocations and runs
// the start-up sweep bookkeeping. Every error means the server must not start.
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
	if plan.Migrate {
		// Unreachable while layoutMigrationAvailable is false.
		return TaskIsolation{}, errors.New("task isolation: the per-task layout migration is not implemented in this build")
	}
	iso := TaskIsolation{Mode: plan.Mode, Layout: plan.Layout, Identities: plan.Identities, MigrationDeferred: plan.MigrationDeferred}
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
	outside, err := pg.ActiveExecIdentitiesOutside(ctx, iso.Range.Low, iso.Range.High)
	if err != nil {
		return TaskIsolation{}, fmt.Errorf("read exec identities: %w", err)
	}
	if len(outside) > 0 {
		return TaskIsolation{}, fmt.Errorf("task isolation: %d active executor uid(s) lie outside %s=%s (first %d); a range must keep every uid already handed out", len(outside), execid.EnvUIDRange, iso.Range, outside[0])
	}
	sweeper := o.Sweeper
	if sweeper == nil {
		sweeper = execid.NotCleanSweeper{}
	}
	if err := sweepReleasedIdentities(ctx, pg, iso.Epoch, sweeper); err != nil {
		return TaskIsolation{}, err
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
	freed := 0
	for _, uid := range cands {
		clean, err := sw.Clean(ctx, uid)
		if err != nil {
			log.Printf("[isolation] sweep of uid %d failed, it stays released: %v", uid, err)
			continue
		}
		if !clean {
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
	// cache holds active uids only. TODO(P1b): the release sequence of design
	// 5.1 must delete the scope's entry after pgdb.ReleaseExecIdentity.
	cache sync.Map // pgdb.TargetScopeRef -> execid.Identity
}

// SetTaskIsolation installs the start-up result of ResolveTaskIsolation. It must
// run before any task or conversation starts. Without it identities are off.
func (m *Manager) SetTaskIsolation(iso TaskIsolation) {
	m.identities = &taskIdentities{iso: iso, pg: m.pg}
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
	r := m.identities
	if r == nil || !r.iso.Identities {
		return execid.Identity{}, false
	}
	if id, ok := r.cache.Load(scope); ok {
		return id.(execid.Identity), true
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
	r.cache.Store(scope, id)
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
	if id, ok := r.cache.Load(scope); ok {
		return id.(execid.Identity), true, nil
	}
	uid, fresh, err := r.pg.AllocateExecIdentity(ctx, scope, r.iso.Range.Low, r.iso.Range.High, string(r.iso.Epoch))
	if err != nil {
		if errors.Is(err, pgdb.ErrExecIdentityExhausted) {
			return execid.Identity{}, false, fmt.Errorf("%s cannot start: %w", scopeLabel(scope), err)
		}
		return execid.Identity{}, false, fmt.Errorf("%s cannot start: allocate an executor uid: %w", scopeLabel(scope), err)
	}
	id := execid.IdentityFor(uid)
	r.cache.Store(scope, id)
	if fresh {
		log.Printf("[isolation] %s: executor uid %d allocated (mode %s, epoch %s)", scopeLabel(scope), uid, r.iso.Mode, r.iso.Epoch)
	}
	return id, true, nil
}

// ensureTaskIdentity is EnsureTaskIdentity for a task id as the engine stores it.
func (m *Manager) ensureTaskIdentity(ctx context.Context, taskID string) error {
	if !m.TaskIdentitiesEnabled() {
		return nil
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return fmt.Errorf("task %q cannot start: no numeric id for its executor identity", taskID)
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
