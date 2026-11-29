package db

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

// ReleaseExecIdentity drives a scope's uid through the whole release in one go
// (draining, then released), for tests that only need a released uid.
func (d *DB) ReleaseExecIdentity(ctx context.Context, scope TargetScopeRef, epoch string) (uint32, bool, error) {
	uid, ok, err := d.BeginExecIdentityRelease(ctx, scope, "test release")
	if err != nil || !ok {
		return uid, ok, err
	}
	return uid, true, d.CompleteExecIdentityRelease(ctx, uid, epoch)
}

func rowOf(t *testing.T, d *DB, uid uint32) ExecIdentity {
	t.Helper()
	r, ok, err := d.ExecIdentityByUID(context.Background(), uid)
	if err != nil || !ok {
		t.Fatalf("row of %d: %v %v", uid, ok, err)
	}
	return r
}

// TestExecIdentityReleaseStateMachine walks every allowed transition and tries
// every refused one.
func TestExecIdentityReleaseStateMachine(t *testing.T) {
	d := execIDsDB(t)
	ctx := context.Background()
	const lo, hi = 22000, 22009
	s := taskScope(1)
	uid, _ := mustAlloc(t, d, s, lo, hi, "e1")

	// Refused from active: complete, quarantine, retry.
	if err := d.CompleteExecIdentityRelease(ctx, uid, "e1"); !errors.Is(err, ErrExecIdentityNotDraining) {
		t.Fatalf("active -> released: %v", err)
	}
	if err := d.QuarantineExecIdentity(ctx, uid, "x"); !errors.Is(err, ErrExecIdentityNotDraining) {
		t.Fatalf("active -> quarantined: %v", err)
	}
	if _, err := d.RetryExecIdentityRelease(ctx, uid, "retry"); err == nil {
		t.Fatal("retry of an active uid")
	}
	if _, _, err := d.BeginExecIdentityRelease(ctx, s, ""); err == nil {
		t.Fatal("release without a reason")
	}
	if ok, _ := d.MarkExecIdentityFree(ctx, uid, "e2"); ok {
		t.Fatal("active -> free")
	}

	// active -> draining.
	got, ok, err := d.BeginExecIdentityRelease(ctx, s, "task deleted")
	if err != nil || !ok || got != uid {
		t.Fatalf("active -> draining: %d %v %v", got, ok, err)
	}
	r := rowOf(t, d, uid)
	if r.State != ExecIdentityDraining || r.Reason != "task deleted" || r.DrainingAt == nil || r.ReleaseAttempts != 1 {
		t.Fatalf("draining row: %+v", r)
	}
	// While draining: no second release, no allocation, no lookup as active.
	if _, _, err := d.BeginExecIdentityRelease(ctx, s, "again"); !errors.Is(err, ErrExecIdentityDraining) {
		t.Fatalf("draining -> draining: %v", err)
	}
	if _, _, err := d.allocateExecIdentity(ctx, s, lo, hi, "e1", false); !errors.Is(err, ErrExecIdentityDraining) {
		t.Fatalf("allocation while draining: %v", err)
	}
	if _, ok, _ := d.ExecIdentityForScope(ctx, s); ok {
		t.Fatal("a draining uid is looked up as active")
	}
	if ok, _ := d.MarkExecIdentityFree(ctx, uid, "e2"); ok {
		t.Fatal("draining -> free")
	}
	if _, err := d.RetryExecIdentityRelease(ctx, uid, "retry"); err == nil {
		t.Fatal("retry of a draining uid")
	}

	// draining -> quarantined.
	if err := d.QuarantineExecIdentity(ctx, uid, "reap: uid still has processes"); err != nil {
		t.Fatal(err)
	}
	r = rowOf(t, d, uid)
	if r.State != ExecIdentityQuarantined || r.Reason != "reap: uid still has processes" || r.QuarantinedAt == nil {
		t.Fatalf("quarantined row: %+v", r)
	}
	var held *ExecIdentityHeldError
	if _, _, err := d.allocateExecIdentity(ctx, s, lo, hi, "e1", false); !errors.Is(err, ErrExecIdentityQuarantined) ||
		!errors.As(err, &held) || held.UID != uid || !strings.Contains(err.Error(), "still has processes") {
		t.Fatalf("allocation while quarantined: %v", err)
	}
	if h, err := d.HeldExecIdentity(ctx, s); err != nil || h == nil || h.State != ExecIdentityQuarantined {
		t.Fatalf("held: %+v %v", h, err)
	}
	if err := d.CompleteExecIdentityRelease(ctx, uid, "e1"); !errors.Is(err, ErrExecIdentityNotDraining) {
		t.Fatalf("quarantined -> released: %v", err)
	}
	if err := d.QuarantineExecIdentity(ctx, uid, "y"); !errors.Is(err, ErrExecIdentityNotDraining) {
		t.Fatalf("quarantined -> quarantined: %v", err)
	}
	if ok, _ := d.MarkExecIdentityFree(ctx, uid, "e2"); ok {
		t.Fatal("quarantined -> free")
	}
	// The other scopes keep allocating, never the quarantined uid.
	other, _ := mustAlloc(t, d, taskScope(2), lo, hi, "e1")
	if other == uid {
		t.Fatal("quarantined uid handed out")
	}

	// quarantined -> draining by BeginExecIdentityRelease (a retried delete) ...
	if got, ok, err := d.BeginExecIdentityRelease(ctx, s, "task deleted (retry)"); err != nil || !ok || got != uid {
		t.Fatalf("quarantined -> draining (begin): %d %v %v", got, ok, err)
	}
	if err := d.QuarantineExecIdentity(ctx, uid, "again"); err != nil {
		t.Fatal(err)
	}
	// ... and by RetryExecIdentityRelease (start-up, operator).
	rr, err := d.RetryExecIdentityRelease(ctx, uid, "operator retry")
	if err != nil || rr.State != ExecIdentityDraining || rr.TaskID != 1 || rr.ReleaseAttempts != 3 {
		t.Fatalf("quarantined -> draining (retry): %+v %v", rr, err)
	}
	// draining -> released.
	if err := d.CompleteExecIdentityRelease(ctx, uid, "e1"); err != nil {
		t.Fatal(err)
	}
	r = rowOf(t, d, uid)
	if r.State != ExecIdentityReleased || r.ReleasedEpoch != "e1" || r.Reason != "" || r.ReleasedAt == nil {
		t.Fatalf("released row: %+v", r)
	}
	if err := d.QuarantineExecIdentity(ctx, uid, "late"); !errors.Is(err, ErrExecIdentityNotDraining) {
		t.Fatalf("released -> quarantined: %v", err)
	}
	if _, _, err := d.BeginExecIdentityRelease(ctx, s, "x"); err != nil {
		t.Fatalf("begin on a released scope: %v", err)
	}
	// The scope runs again: a fresh uid, never the released one.
	again, fresh := mustAlloc(t, d, s, lo, hi, "e1")
	if !fresh || again == uid {
		t.Fatalf("rerun after release: %d %v", again, fresh)
	}
	// released -> free only in a later epoch.
	if ok, _ := d.MarkExecIdentityFree(ctx, uid, "e1"); ok {
		t.Fatal("released -> free in its own epoch")
	}
	if ok, err := d.MarkExecIdentityFree(ctx, uid, "e2"); err != nil || !ok {
		t.Fatalf("released -> free: %v %v", ok, err)
	}
	// free -> active resets the release columns.
	for i := int64(10); ; i++ {
		u, _ := mustAlloc(t, d, taskScope(i), lo, hi, "e2")
		if u == uid {
			break
		}
		if i > 30 {
			t.Fatal("the free uid was never handed out")
		}
	}
	r = rowOf(t, d, uid)
	if r.State != ExecIdentityActive || r.ReleasedEpoch != "" || r.ReleaseAttempts != 0 || r.QuarantinedAt != nil {
		t.Fatalf("reused row: %+v", r)
	}
}

// TestExecIdentityStaleDraining: a release the previous server did not finish is
// quarantined at start-up; revert-layout never releases a draining or
// quarantined uid.
func TestExecIdentityStaleDraining(t *testing.T) {
	d := execIDsDB(t)
	ctx := context.Background()
	const lo, hi = 22100, 22109
	a, _ := mustAlloc(t, d, taskScope(1), lo, hi, "e1")
	b, _ := mustAlloc(t, d, taskScope(2), lo, hi, "e1")
	c, _ := mustAlloc(t, d, taskScope(3), lo, hi, "e1")
	if _, _, err := d.BeginExecIdentityRelease(ctx, taskScope(1), "archived"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.BeginExecIdentityRelease(ctx, taskScope(2), "deleted"); err != nil {
		t.Fatal(err)
	}
	if err := d.QuarantineExecIdentity(ctx, b, "cleanup failed"); err != nil {
		t.Fatal(err)
	}
	got, err := d.QuarantineStaleDrainingIdentities(ctx, "the server stopped during the release")
	if err != nil || fmt.Sprint(got) != fmt.Sprint([]uint32{a}) {
		t.Fatalf("stale draining: %v %v", got, err)
	}
	if r := rowOf(t, d, a); r.State != ExecIdentityQuarantined || !strings.Contains(r.Reason, "stopped") {
		t.Fatalf("stale row: %+v", r)
	}
	if r := rowOf(t, d, b); r.Reason != "cleanup failed" {
		t.Fatalf("quarantined row changed: %+v", r)
	}
	if _, _, err := d.BeginExecIdentityRelease(ctx, taskScope(3), "x"); err != nil {
		t.Fatal(err)
	}
	released, err := d.ReleaseAllExecIdentities(ctx, "e1")
	if err != nil || len(released) != 0 {
		t.Fatalf("release all: %v %v", released, err)
	}
	for _, uid := range []uint32{a, b, c} {
		if r := rowOf(t, d, uid); r.State != ExecIdentityQuarantined {
			t.Fatalf("revert-layout changed %d: %+v", uid, r)
		}
	}
	list, err := d.ExecIdentitiesInState(ctx, ExecIdentityQuarantined)
	if err != nil || len(list) != 3 {
		t.Fatalf("quarantined list: %v %v", list, err)
	}
}

// TestExecIdentityReleaseMigration applies 0021 over a 0020 database that holds
// rows, re-runs it by hand, and checks the new constraints.
func TestExecIdentityReleaseMigration(t *testing.T) {
	dsn := scratchDSN(t, "exec_ids_release")
	all := migrationsFS()
	upTo20 := fstest.MapFS{}
	entries, err := fs.ReadDir(all, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() > "0020_~" {
			continue
		}
		data, err := fs.ReadFile(all, e.Name())
		if err != nil {
			t.Fatal(err)
		}
		upTo20[e.Name()] = &fstest.MapFile{Data: data}
	}
	old, err := openWithMigrations(dsn, upTo20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`INSERT INTO exec_identities(uid,task_id,state,allocated_epoch) VALUES (22200,1,'active','e1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`INSERT INTO exec_identities(uid,task_id,state,allocated_epoch,released_epoch) VALUES (22201,2,'released','e1','e1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`INSERT INTO exec_identities(uid,state,allocated_epoch) VALUES (22202,'draining','e1')`); err == nil {
		t.Fatal("0020 accepted draining")
	}
	old.Close()

	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open with 0021: %v", err)
	}
	defer d.Close()
	content, err := fs.ReadFile(all, "0021_exec_identity_release.sql")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := d.Exec(string(content)); err != nil {
			t.Fatalf("re-running 0021: %v", err)
		}
	}
	if r := rowOf(t, d, 22200); r.State != ExecIdentityActive || r.TaskID != 1 {
		t.Fatalf("row kept: %+v", r)
	}
	for name, q := range map[string]string{
		"draining without scope":    `INSERT INTO exec_identities(uid,state,allocated_epoch,draining_at) VALUES (22210,'draining','e',now())`,
		"draining without time":     `INSERT INTO exec_identities(uid,task_id,state,allocated_epoch) VALUES (22211,5,'draining','e')`,
		"quarantined without why":   `INSERT INTO exec_identities(uid,task_id,state,allocated_epoch,quarantined_at) VALUES (22212,6,'quarantined','e',now())`,
		"second held for a task":    `INSERT INTO exec_identities(uid,task_id,state,allocated_epoch,state_reason,quarantined_at) VALUES (22213,1,'quarantined','e','x',now())`,
		"free without epoch":        `INSERT INTO exec_identities(uid,task_id,state,allocated_epoch) VALUES (22214,7,'free','e')`,
		"unknown state":             `INSERT INTO exec_identities(uid,task_id,state,allocated_epoch) VALUES (22215,8,'gone','e')`,
		"quarantined with two refs": `INSERT INTO exec_identities(uid,task_id,conversation_id,state,allocated_epoch,state_reason,quarantined_at) VALUES (22216,9,9,'quarantined','e','x',now())`,
	} {
		if _, err := d.Exec(q); err == nil {
			t.Errorf("%s: insert accepted", name)
		}
	}
	if _, err := d.Exec(`INSERT INTO exec_identities(uid,conversation_id,state,allocated_epoch,state_reason,quarantined_at) VALUES (22220,1,'quarantined','e','x',now())`); err != nil {
		t.Fatalf("a valid quarantined row: %v", err)
	}
}
