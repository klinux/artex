package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/execid"
)

// Per-task executor identities (migration 0020, docs/design/task-egress-isolation.md
// section 5.1). The policy (range, epoch, sweep) lives in package execid; this
// file only stores it.

// execIdentityLock serializes allocations across every server sharing the
// database. 7337741001-7337741004 and 7337741010 are taken (db.go,
// companies.go, finding_traffic.go, server/finding_retests.go).
const execIdentityLock int64 = 7337741011

// Exec identity states (migrations 0020 and 0021). The allowed transitions:
//
//	(no row) -> active        allocation of a never-used uid
//	free -> active            allocation of a uid swept clean in an earlier epoch
//	active -> draining        BeginExecIdentityRelease, before any teardown
//	quarantined -> draining   BeginExecIdentityRelease, a retry
//	draining -> released      CompleteExecIdentityRelease, every step succeeded
//	draining -> quarantined   QuarantineExecIdentity, a step failed
//	released -> free          MarkExecIdentityFree, earlier epoch, swept clean
//	active -> released        ReleaseAllExecIdentities only (revert-layout)
//
// Every other change is refused. A scope holds at most one active, draining or
// quarantined row (unique indexes), and the allocation refuses a scope whose row
// is draining or quarantined.
const (
	ExecIdentityActive      = "active"
	ExecIdentityDraining    = "draining"
	ExecIdentityQuarantined = "quarantined"
	ExecIdentityReleased    = "released"
	ExecIdentityFree        = "free"
)

// ErrExecIdentityExhausted means the range has no uid that was never used and
// none proven clean: a new scope cannot get an identity in this epoch.
var ErrExecIdentityExhausted = errors.New("no executor uid left in this container lifetime: restart ARTEX to recycle executor ids")

// ErrExecIdentityNoScope means the task or conversation of an allocation does
// not exist. exec_identities has no foreign key (a row outlives its scope), so
// the allocation checks the scope itself: an invented id must not take a uid.
var ErrExecIdentityNoScope = errors.New("no such task or conversation")

// ErrExecIdentityDraining means the scope's uid is being released: the scope's
// work is being torn down and it cannot be admitted (nor get another uid) until
// the release ends.
var ErrExecIdentityDraining = errors.New("its executor uid is being released")

// ErrExecIdentityQuarantined means a step of the release of the scope's uid
// failed. The scope cannot be admitted until a retry completes the release.
var ErrExecIdentityQuarantined = errors.New("its executor uid is quarantined")

// ErrExecIdentityNotDraining means a release step was recorded for a uid that is
// not draining (a concurrent retry or an operator change took it over).
var ErrExecIdentityNotDraining = errors.New("the executor uid is not being released")

// ExecIdentityHeldError is the allocation refusal for a scope whose uid is
// draining or quarantined; it wraps ErrExecIdentityDraining or
// ErrExecIdentityQuarantined.
type ExecIdentityHeldError struct {
	UID    uint32
	State  string
	Reason string
}

func (e *ExecIdentityHeldError) Error() string {
	msg := fmt.Sprintf("executor uid %d is %s", e.UID, e.State)
	if e.State == ExecIdentityDraining {
		msg = fmt.Sprintf("executor uid %d is being released", e.UID)
	}
	if e.Reason != "" {
		msg += ": " + e.Reason
	}
	return msg
}

func (e *ExecIdentityHeldError) Unwrap() error {
	if e.State == ExecIdentityDraining {
		return ErrExecIdentityDraining
	}
	return ErrExecIdentityQuarantined
}

// ExecIdentity is one row of exec_identities.
type ExecIdentity struct {
	UID            uint32
	TaskID         int64 // 0 when not set
	ConversationID int64 // 0 when not set
	State          string
	AllocatedEpoch string
	ReleasedEpoch  string
	// Reason is why the uid is draining or quarantined (empty otherwise).
	Reason          string
	DrainingAt      *time.Time
	QuarantinedAt   *time.Time
	ReleasedAt      *time.Time
	ReleaseAttempts int
}

// Scope is the row's task or conversation.
func (r ExecIdentity) Scope() TargetScopeRef {
	return TargetScopeRef{TaskID: r.TaskID, ConversationID: r.ConversationID}
}

func scopeArgs(s TargetScopeRef) (task, conv any) {
	if s.TaskID > 0 {
		return s.TaskID, nil
	}
	return nil, s.ConversationID
}

// activeIdentityQuery finds the active uid of a scope.
const activeIdentityQuery = `SELECT uid FROM exec_identities
WHERE state='active' AND (task_id=$1 OR conversation_id=$2)`

type ctxRowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func activeIdentity(ctx context.Context, q ctxRowQuerier, scope TargetScopeRef) (uint32, bool, error) {
	task, conv := scopeArgs(scope)
	var uid int64
	err := q.QueryRowContext(ctx, activeIdentityQuery, task, conv).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return uint32(uid), true, nil
}

// ExecIdentityForScope returns the scope's active uid, ok=false when it has
// none. It never allocates.
func (d *DB) ExecIdentityForScope(ctx context.Context, scope TargetScopeRef) (uint32, bool, error) {
	if err := scope.check(); err != nil {
		return 0, false, err
	}
	return activeIdentity(ctx, d, scope)
}

// AllocateExecIdentity returns the scope's active uid, allocating one from
// [low, high] when it has none. fresh reports a new allocation.
//
// A new uid is the lowest one in the range that has no row at all (never used,
// so allocation is monotonic), else the lowest 'free' one (released in an
// earlier epoch and swept clean). A 'released' uid is never handed out: it
// becomes 'free' only through MarkExecIdentityFree. When neither exists the
// call fails with ErrExecIdentityExhausted, and the caller must not start the
// scope's run (fail closed). Allocations are serialized by an advisory lock;
// the unique indexes on the active scope are the second guard.
//
// A new uid is only handed out to a scope that exists: a task row (in any state:
// an archived task keeps its row and gets a uid back at its restore) or a
// conversation row, else ErrExecIdentityNoScope. The row is locked FOR KEY SHARE
// in the allocating transaction, so a concurrent delete waits for the commit and
// then releases the uid it finds, instead of leaving one behind for a scope it
// already removed.
func (d *DB) AllocateExecIdentity(ctx context.Context, scope TargetScopeRef, low, high uint32, epoch string) (uid uint32, fresh bool, err error) {
	return d.allocateExecIdentity(ctx, scope, low, high, epoch, true)
}

// allocateExecIdentity is AllocateExecIdentity; requireScope=false skips the
// scope check (tests of the allocator itself, with made-up scopes).
func (d *DB) allocateExecIdentity(ctx context.Context, scope TargetScopeRef, low, high uint32, epoch string, requireScope bool) (uid uint32, fresh bool, err error) {
	if err := scope.check(); err != nil {
		return 0, false, err
	}
	if low == 0 || low > high || high >= 65536 {
		return 0, false, fmt.Errorf("exec identity range %d-%d is invalid", low, high)
	}
	if epoch == "" {
		return 0, false, errors.New("exec identity allocation needs an epoch")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, execIdentityLock); err != nil {
		return 0, false, fmt.Errorf("lock exec identities: %w", err)
	}
	if uid, ok, err := activeIdentity(ctx, tx, scope); err != nil || ok {
		return uid, false, err
	}
	if held, err := heldIdentity(ctx, tx, scope); err != nil {
		return 0, false, err
	} else if held != nil {
		return 0, false, held
	}
	if requireScope {
		q := `SELECT 1 FROM tasks WHERE id=$1 FOR KEY SHARE`
		id := scope.TaskID
		if scope.ConversationID > 0 {
			q, id = `SELECT 1 FROM conversations WHERE id=$1 FOR KEY SHARE`, scope.ConversationID
		}
		var one int
		if err := tx.QueryRowContext(ctx, q, id).Scan(&one); errors.Is(err, sql.ErrNoRows) {
			return 0, false, ErrExecIdentityNoScope
		} else if err != nil {
			return 0, false, fmt.Errorf("check the scope of the exec identity: %w", err)
		}
	}
	task, conv := scopeArgs(scope)
	var got int64
	err = tx.QueryRowContext(ctx, `
INSERT INTO exec_identities(uid, task_id, conversation_id, state, allocated_epoch)
SELECT g, $3::bigint, $4::bigint, 'active', $5
FROM generate_series($1::int, $2::int) AS g
WHERE NOT EXISTS (SELECT 1 FROM exec_identities e WHERE e.uid = g)
ORDER BY g LIMIT 1
RETURNING uid`, int64(low), int64(high), task, conv, epoch).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `
UPDATE exec_identities SET task_id=$3, conversation_id=$4, state='active', allocated_epoch=$5,
       allocated_at=now(), released_at=NULL, released_epoch=NULL, state_reason=NULL,
       draining_at=NULL, quarantined_at=NULL, release_attempts=0
WHERE uid = (SELECT uid FROM exec_identities
             WHERE state='free' AND uid BETWEEN $1 AND $2 ORDER BY uid LIMIT 1)
RETURNING uid`, int64(low), int64(high), task, conv, epoch).Scan(&got)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false, fmt.Errorf("%w (range %d-%d)", ErrExecIdentityExhausted, low, high)
		}
	}
	if err != nil {
		return 0, false, fmt.Errorf("allocate exec identity: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return uint32(got), true, nil
}

// heldIdentity returns the refusal for a scope whose uid is draining or
// quarantined, nil when it has none.
func heldIdentity(ctx context.Context, q ctxRowQuerier, scope TargetScopeRef) (*ExecIdentityHeldError, error) {
	task, conv := scopeArgs(scope)
	var uid int64
	var e ExecIdentityHeldError
	err := q.QueryRowContext(ctx, `SELECT uid, state, COALESCE(state_reason,'') FROM exec_identities
WHERE state IN ('draining','quarantined') AND (task_id=$1 OR conversation_id=$2)`, task, conv).Scan(&uid, &e.State, &e.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e.UID = uint32(uid)
	return &e, nil
}

// HeldExecIdentity reports the draining or quarantined uid of a scope as the
// allocation would refuse it (nil when the scope has none).
func (d *DB) HeldExecIdentity(ctx context.Context, scope TargetScopeRef) (*ExecIdentityHeldError, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	return heldIdentity(ctx, d, scope)
}

// BeginExecIdentityRelease marks the scope's uid draining with reason, the first
// step of a release (design 5.1, "P1c status"): it must run before any teardown
// of the scope starts. An active uid and a quarantined one (a retry) move to
// draining; ok is false when the scope holds no uid. A scope whose uid is
// already draining is refused with ErrExecIdentityDraining: one release at a
// time. The allocation lock is taken, so a concurrent allocation for the scope
// either finished before (and its uid is the one drained) or sees the draining
// row and is refused.
func (d *DB) BeginExecIdentityRelease(ctx context.Context, scope TargetScopeRef, reason string) (uid uint32, ok bool, err error) {
	if err := scope.check(); err != nil {
		return 0, false, err
	}
	if reason == "" {
		return 0, false, errors.New("an exec identity release needs a reason")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, execIdentityLock); err != nil {
		return 0, false, fmt.Errorf("lock exec identities: %w", err)
	}
	task, conv := scopeArgs(scope)
	var got int64
	var state string
	err = tx.QueryRowContext(ctx, `SELECT uid, state FROM exec_identities
WHERE state IN ('active','draining','quarantined') AND (task_id=$1 OR conversation_id=$2)
FOR UPDATE`, task, conv).Scan(&got, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if state == ExecIdentityDraining {
		return uint32(got), false, &ExecIdentityHeldError{UID: uint32(got), State: state}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE exec_identities
SET state='draining', draining_at=now(), state_reason=$2, release_attempts=release_attempts+1
WHERE uid=$1`, got, reason); err != nil {
		return 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return uint32(got), true, nil
}

// RetryExecIdentityRelease moves a quarantined uid back to draining for another
// release attempt (start-up, operator). It returns the row, now draining; a uid
// that is not quarantined is refused.
func (d *DB) RetryExecIdentityRelease(ctx context.Context, uid uint32, reason string) (ExecIdentity, error) {
	if reason == "" {
		return ExecIdentity{}, errors.New("an exec identity release needs a reason")
	}
	rows, err := d.queryExecIdentities(ctx, `
UPDATE exec_identities SET state='draining', draining_at=now(), state_reason=$2, release_attempts=release_attempts+1
WHERE uid=$1 AND state='quarantined' RETURNING `+execIdentityColumns, int64(uid), reason)
	if err != nil {
		return ExecIdentity{}, err
	}
	if len(rows) == 0 {
		return ExecIdentity{}, fmt.Errorf("executor uid %d is not quarantined", uid)
	}
	return rows[0], nil
}

// CompleteExecIdentityRelease marks a draining uid released in epoch, the last
// step of a release: every earlier step succeeded. It is never handed out again
// in epoch. A uid that is not draining is refused (ErrExecIdentityNotDraining).
func (d *DB) CompleteExecIdentityRelease(ctx context.Context, uid uint32, epoch string) error {
	if epoch == "" {
		return errors.New("exec identity release needs an epoch")
	}
	return d.drainingUpdate(ctx, uid, `UPDATE exec_identities
SET state='released', released_at=now(), released_epoch=$2, state_reason=NULL
WHERE uid=$1 AND state='draining'`, epoch)
}

// QuarantineExecIdentity records that a release step of a draining uid failed:
// the uid moves to quarantined with reason and stays bound to its scope, never
// handed out, until a retry completes the release. A uid that is not draining is
// refused (ErrExecIdentityNotDraining).
func (d *DB) QuarantineExecIdentity(ctx context.Context, uid uint32, reason string) error {
	if reason == "" {
		reason = "release failed"
	}
	return d.drainingUpdate(ctx, uid, `UPDATE exec_identities
SET state='quarantined', quarantined_at=now(), state_reason=$2
WHERE uid=$1 AND state='draining'`, reason)
}

func (d *DB) drainingUpdate(ctx context.Context, uid uint32, query, arg string) error {
	res, err := d.ExecContext(ctx, query, int64(uid), arg)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("uid %d: %w", uid, ErrExecIdentityNotDraining)
	}
	return nil
}

// QuarantineStaleDrainingIdentities moves every draining uid to quarantined
// with reason. At start-up a draining row is a release the previous server did
// not finish (it stopped or crashed midway): no release is in progress in this
// process, so the row is quarantined and retried like any other.
func (d *DB) QuarantineStaleDrainingIdentities(ctx context.Context, reason string) ([]uint32, error) {
	return d.execIdentityUIDs(ctx, `UPDATE exec_identities
SET state='quarantined', quarantined_at=now(), state_reason=$1
WHERE state='draining' RETURNING uid`, reason)
}

// ExecIdentitiesInState lists the rows in state, ordered by uid.
func (d *DB) ExecIdentitiesInState(ctx context.Context, state string) ([]ExecIdentity, error) {
	return d.queryExecIdentities(ctx, `SELECT `+execIdentityColumns+` FROM exec_identities WHERE state=$1 ORDER BY uid`, state)
}

// ExecIdentityByUID returns the row of uid (ok=false when it has none).
func (d *DB) ExecIdentityByUID(ctx context.Context, uid uint32) (ExecIdentity, bool, error) {
	rows, err := d.queryExecIdentities(ctx, `SELECT `+execIdentityColumns+` FROM exec_identities WHERE uid=$1`, int64(uid))
	if err != nil || len(rows) == 0 {
		return ExecIdentity{}, false, err
	}
	return rows[0], true, nil
}

// ReleaseAllExecIdentities marks every active uid released in epoch
// (revert-layout). The rows stay, so none of those uids is handed out again
// before the sweep of a later epoch proves it clean. It returns the uids. A
// draining or quarantined uid is not released: draining ones become quarantined
// (no release runs while revert-layout holds the instance lock) and stay so
// until a start with the per-task layout retries them.
func (d *DB) ReleaseAllExecIdentities(ctx context.Context, epoch string) ([]uint32, error) {
	if epoch == "" {
		return nil, errors.New("exec identity release needs an epoch")
	}
	if _, err := d.QuarantineStaleDrainingIdentities(ctx, "revert-layout ran while the release was unfinished"); err != nil {
		return nil, err
	}
	return d.execIdentityUIDs(ctx, `UPDATE exec_identities SET state='released', released_at=now(), released_epoch=$1
WHERE state='active' RETURNING uid`, epoch)
}

// ReleasedExecIdentitiesBefore lists the uids released in an epoch other than
// epoch, the candidates of the start-up sweep.
func (d *DB) ReleasedExecIdentitiesBefore(ctx context.Context, epoch string) ([]uint32, error) {
	return d.execIdentityUIDs(ctx, `SELECT uid FROM exec_identities
WHERE state='released' AND released_epoch <> $1 ORDER BY uid`, epoch)
}

// MarkExecIdentityFree turns a uid released in an earlier epoch into 'free'.
// The caller must have swept it clean first. A uid released in the current
// epoch, or not released at all, is left alone (ok=false).
func (d *DB) MarkExecIdentityFree(ctx context.Context, uid uint32, epoch string) (bool, error) {
	if epoch == "" {
		return false, errors.New("exec identity sweep needs an epoch")
	}
	res, err := d.ExecContext(ctx, `UPDATE exec_identities SET state='free'
WHERE uid=$1 AND state='released' AND released_epoch <> $2`, int64(uid), epoch)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RetainedExecIdentitiesOutside lists the retained rows (active, draining or
// quarantined) whose uid lies outside [low, high]: scopes allocated under a
// wider range. Each may still have processes or files (a draining or
// quarantined one is a release not finished), which the firewall of the
// current range would not police.
func (d *DB) RetainedExecIdentitiesOutside(ctx context.Context, low, high uint32) ([]ExecIdentity, error) {
	return d.queryExecIdentities(ctx, `SELECT `+execIdentityColumns+` FROM exec_identities
WHERE state IN ('active','draining','quarantined') AND (uid < $1 OR uid > $2) ORDER BY uid`, int64(low), int64(high))
}

// UnusedExecUIDs returns up to n uids of [low, high] that have no row at all
// (never handed out), highest first: the isolation self-test borrows them for its
// probes, as far as possible from the lowest-first allocation.
func (d *DB) UnusedExecUIDs(ctx context.Context, low, high uint32, n int) ([]uint32, error) {
	return d.execIdentityUIDs(ctx, `SELECT g FROM generate_series($1::int, $2::int) AS g
WHERE NOT EXISTS (SELECT 1 FROM exec_identities e WHERE e.uid = g)
ORDER BY g DESC LIMIT $3`, int64(low), int64(high), n)
}

// execIdentityColumns are the columns queryExecIdentities scans.
const execIdentityColumns = `uid, COALESCE(task_id,0), COALESCE(conversation_id,0), state,
       allocated_epoch, COALESCE(released_epoch,''), COALESCE(state_reason,''),
       draining_at, quarantined_at, released_at, release_attempts`

// ExecIdentities returns every row, ordered by uid (tests, diagnostics, the API).
func (d *DB) ExecIdentities(ctx context.Context) ([]ExecIdentity, error) {
	return d.queryExecIdentities(ctx, `SELECT `+execIdentityColumns+` FROM exec_identities ORDER BY uid`)
}

func (d *DB) queryExecIdentities(ctx context.Context, query string, args ...any) ([]ExecIdentity, error) {
	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExecIdentity
	for rows.Next() {
		var r ExecIdentity
		var uid int64
		var draining, quarantined, released sql.NullTime
		if err := rows.Scan(&uid, &r.TaskID, &r.ConversationID, &r.State, &r.AllocatedEpoch, &r.ReleasedEpoch,
			&r.Reason, &draining, &quarantined, &released, &r.ReleaseAttempts); err != nil {
			return nil, err
		}
		r.UID = uint32(uid)
		r.DrainingAt, r.QuarantinedAt, r.ReleasedAt = nullTime(draining), nullTime(quarantined), nullTime(released)
		out = append(out, r)
	}
	return out, rows.Err()
}

func nullTime(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time
	return &v
}

func (d *DB) execIdentityUIDs(ctx context.Context, query string, args ...any) ([]uint32, error) {
	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uint32
	for rows.Next() {
		var uid int64
		if err := rows.Scan(&uid); err != nil {
			return nil, err
		}
		out = append(out, uint32(uid))
	}
	return out, rows.Err()
}

// ExecLayout reads the persisted run-directory layout (settings exec_layout
// and exec_layout_version); missing keys come back with Set=false.
func (d *DB) ExecLayout() (execid.StoredLayout, error) {
	var s execid.StoredLayout
	var err error
	if s.Layout, s.Set, err = d.GetSetting(execid.SettingLayout); err != nil {
		return s, err
	}
	if s.Version, s.VersionSet, err = d.GetSetting(execid.SettingLayoutVersion); err != nil {
		return s, err
	}
	return s, nil
}

// SetExecLayout persists the layout and its version in one transaction, so a
// reader never sees one key without the other.
func (d *DB) SetExecLayout(layout execid.Layout, version int) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, kv := range [][2]string{{execid.SettingLayout, string(layout)}, {execid.SettingLayoutVersion, strconv.Itoa(version)}} {
		if _, err := tx.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, kv[0], kv[1]); err != nil {
			return err
		}
	}
	return tx.Commit()
}
