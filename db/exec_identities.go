package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"github.com/Autumn-27/artex/execid"
)

// Per-task executor identities (migration 0020, docs/design/task-egress-isolation.md
// section 5.1). The policy (range, epoch, sweep) lives in package execid; this
// file only stores it.

// execIdentityLock serializes allocations across every server sharing the
// database. 7337741001-7337741004 and 7337741010 are taken (db.go,
// companies.go, finding_traffic.go, server/finding_retests.go).
const execIdentityLock int64 = 7337741011

// Exec identity states.
const (
	ExecIdentityActive   = "active"
	ExecIdentityReleased = "released"
	ExecIdentityFree     = "free"
)

// ErrExecIdentityExhausted means the range has no uid that was never used and
// none proven clean: a new scope cannot get an identity in this epoch.
var ErrExecIdentityExhausted = errors.New("no executor uid left in this container lifetime: restart ARTEX to recycle executor ids")

// ErrExecIdentityNoScope means the task or conversation of an allocation does
// not exist. exec_identities has no foreign key (a row outlives its scope), so
// the allocation checks the scope itself: an invented id must not take a uid.
var ErrExecIdentityNoScope = errors.New("no such task or conversation")

// ExecIdentity is one row of exec_identities.
type ExecIdentity struct {
	UID            uint32
	TaskID         int64 // 0 when not set
	ConversationID int64 // 0 when not set
	State          string
	AllocatedEpoch string
	ReleasedEpoch  string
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
       allocated_at=now(), released_at=NULL, released_epoch=NULL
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

// ReleaseExecIdentity marks the scope's active uid released in epoch. It is the
// last step of the release sequence (design 5.1: network closed, processes
// reaped, run dirs handled, then this); the caller does the earlier steps. ok
// is false when the scope had no active uid.
func (d *DB) ReleaseExecIdentity(ctx context.Context, scope TargetScopeRef, epoch string) (uid uint32, ok bool, err error) {
	if err := scope.check(); err != nil {
		return 0, false, err
	}
	if epoch == "" {
		return 0, false, errors.New("exec identity release needs an epoch")
	}
	task, conv := scopeArgs(scope)
	var got int64
	err = d.QueryRowContext(ctx, `
UPDATE exec_identities SET state='released', released_at=now(), released_epoch=$3
WHERE state='active' AND (task_id=$1 OR conversation_id=$2)
RETURNING uid`, task, conv, epoch).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return uint32(got), true, nil
}

// ReleaseAllExecIdentities marks every active uid released in epoch
// (revert-layout). The rows stay, so none of those uids is handed out again
// before the sweep of a later epoch proves it clean. It returns the uids.
func (d *DB) ReleaseAllExecIdentities(ctx context.Context, epoch string) ([]uint32, error) {
	if epoch == "" {
		return nil, errors.New("exec identity release needs an epoch")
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

// ActiveExecIdentitiesOutside lists active uids outside [low, high]: scopes
// allocated under a wider range, which the firewall of the current range would
// not police.
func (d *DB) ActiveExecIdentitiesOutside(ctx context.Context, low, high uint32) ([]uint32, error) {
	return d.execIdentityUIDs(ctx, `SELECT uid FROM exec_identities
WHERE state='active' AND (uid < $1 OR uid > $2) ORDER BY uid`, int64(low), int64(high))
}

// UnusedExecUIDs returns up to n uids of [low, high] that have no row at all
// (never handed out), highest first: the isolation self-test borrows them for its
// probes, as far as possible from the lowest-first allocation.
func (d *DB) UnusedExecUIDs(ctx context.Context, low, high uint32, n int) ([]uint32, error) {
	return d.execIdentityUIDs(ctx, `SELECT g FROM generate_series($1::int, $2::int) AS g
WHERE NOT EXISTS (SELECT 1 FROM exec_identities e WHERE e.uid = g)
ORDER BY g DESC LIMIT $3`, int64(low), int64(high), n)
}

// ExecIdentities returns every row, ordered by uid (tests, diagnostics).
func (d *DB) ExecIdentities(ctx context.Context) ([]ExecIdentity, error) {
	rows, err := d.QueryContext(ctx, `SELECT uid, COALESCE(task_id,0), COALESCE(conversation_id,0), state,
       allocated_epoch, COALESCE(released_epoch,'') FROM exec_identities ORDER BY uid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExecIdentity
	for rows.Next() {
		var r ExecIdentity
		var uid int64
		if err := rows.Scan(&uid, &r.TaskID, &r.ConversationID, &r.State, &r.AllocatedEpoch, &r.ReleasedEpoch); err != nil {
			return nil, err
		}
		r.UID = uint32(uid)
		out = append(out, r)
	}
	return out, rows.Err()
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
