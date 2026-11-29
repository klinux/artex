package db

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/Autumn-27/artex/execid"
)

const execIDMigration = "0020_exec_identities.sql"

func taskScope(id int64) TargetScopeRef { return TargetScopeRef{TaskID: id} }
func convScope(id int64) TargetScopeRef { return TargetScopeRef{ConversationID: id} }

func mustAlloc(t *testing.T, d *DB, s TargetScopeRef, lo, hi uint32, epoch string) (uint32, bool) {
	t.Helper()
	uid, fresh, err := d.allocateExecIdentity(context.Background(), s, lo, hi, epoch, false)
	if err != nil {
		t.Fatalf("allocate %+v: %v", s, err)
	}
	return uid, fresh
}

// TestExecIdentitiesMigrationIdempotent applies 0020 to a database created
// without it, re-runs its SQL by hand, and reopens: nothing fails and the
// migration is recorded once.
func TestExecIdentitiesMigrationIdempotent(t *testing.T) {
	dsn := scratchDSN(t, "exec_ids")
	old, err := openWithMigrations(dsn, fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	var exists bool
	if err := old.QueryRow(`SELECT to_regclass('exec_identities') IS NOT NULL`).Scan(&exists); err != nil || exists {
		t.Fatalf("exec_identities before the migration: %v %v", exists, err)
	}
	old.Close()

	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open with 0020: %v", err)
	}
	defer d.Close()
	uid, _ := mustAlloc(t, d, taskScope(1), 20000, 20009, "e1")
	content, err := fs.ReadFile(migrationsFS(), execIDMigration)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := d.Exec(string(content)); err != nil {
			t.Fatalf("re-running %s: %v", execIDMigration, err)
		}
	}
	again, err := Open(dsn)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer again.Close()
	var n int
	if err := again.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=20`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("schema_migrations rows for 20: %d %v", n, err)
	}
	if got, ok, err := again.ExecIdentityForScope(context.Background(), taskScope(1)); err != nil || !ok || got != uid {
		t.Fatalf("allocation lost by the re-run: %d %v %v", got, ok, err)
	}
	// The constraints hold: an active row needs exactly one scope, a released
	// row its epoch, and uids fit 16 bits.
	for name, q := range map[string]string{
		"two scopes":     `INSERT INTO exec_identities(uid,task_id,conversation_id,state,allocated_epoch) VALUES (30001,1,1,'active','e')`,
		"no scope":       `INSERT INTO exec_identities(uid,state,allocated_epoch) VALUES (30002,'active','e')`,
		"released bare":  `INSERT INTO exec_identities(uid,task_id,state,allocated_epoch) VALUES (30003,2,'released','e')`,
		"uid too large":  `INSERT INTO exec_identities(uid,task_id,state,allocated_epoch) VALUES (70000,3,'active','e')`,
		"bad state":      `INSERT INTO exec_identities(uid,task_id,state,allocated_epoch) VALUES (30004,4,'gone','e')`,
		"second active":  `INSERT INTO exec_identities(uid,task_id,state,allocated_epoch) VALUES (30005,1,'active','e')`,
		"duplicated uid": fmt.Sprintf(`INSERT INTO exec_identities(uid,task_id,state,allocated_epoch) VALUES (%d,9,'active','e')`, uid),
	} {
		if _, err := again.Exec(q); err == nil {
			t.Errorf("%s: insert accepted", name)
		}
	}
}

func execIDsDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(scratchDSN(t, "exec_ids"))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestExecIdentityAllocation(t *testing.T) {
	d := execIDsDB(t)
	ctx := context.Background()
	const lo, hi = 20000, 20004

	if _, ok, err := d.ExecIdentityForScope(ctx, taskScope(7)); err != nil || ok {
		t.Fatalf("lookup before allocation: %v %v", ok, err)
	}
	a, fresh := mustAlloc(t, d, taskScope(7), lo, hi, "e1")
	if a != 20000 || !fresh {
		t.Fatalf("first uid = %d fresh=%v", a, fresh)
	}
	if again, fresh := mustAlloc(t, d, taskScope(7), lo, hi, "e1"); again != a || fresh {
		t.Fatalf("same scope got %d fresh=%v, want %d", again, fresh, a)
	}
	b, _ := mustAlloc(t, d, convScope(7), lo, hi, "e1")
	if b != 20001 {
		t.Fatalf("conversation 7 = %d, want 20001 (task and conversation ids are separate)", b)
	}
	if got, ok, err := d.ExecIdentityForScope(ctx, convScope(7)); err != nil || !ok || got != b {
		t.Fatalf("lookup conversation 7: %d %v %v", got, ok, err)
	}
	for _, bad := range []TargetScopeRef{{}, {TaskID: 1, ConversationID: 1}} {
		if _, _, err := d.allocateExecIdentity(ctx, bad, lo, hi, "e1", false); err == nil {
			t.Errorf("scope %+v accepted", bad)
		}
	}
	for _, r := range [][2]uint32{{0, 5}, {5, 4}, {65530, 65536}} {
		if _, _, err := d.allocateExecIdentity(ctx, taskScope(99), r[0], r[1], "e1", false); err == nil {
			t.Errorf("range %v accepted", r)
		}
	}
	if _, _, err := d.allocateExecIdentity(ctx, taskScope(99), lo, hi, "", false); err == nil {
		t.Error("empty epoch accepted")
	}

	// Release, then allocate past it: the released uid is skipped in its epoch.
	if uid, ok, err := d.ReleaseExecIdentity(ctx, taskScope(7), "e1"); err != nil || !ok || uid != a {
		t.Fatalf("release: %d %v %v", uid, ok, err)
	}
	if _, ok, err := d.ReleaseExecIdentity(ctx, taskScope(7), "e1"); err != nil || ok {
		t.Fatalf("second release: %v %v", ok, err)
	}
	if _, ok, _ := d.ExecIdentityForScope(ctx, taskScope(7)); ok {
		t.Fatal("released scope still has an active uid")
	}
	// The scope runs again: it gets a new uid, never its released one.
	c, _ := mustAlloc(t, d, taskScope(7), lo, hi, "e1")
	if c != 20002 {
		t.Fatalf("re-run of task 7 = %d, want 20002", c)
	}
	seen := map[uint32]bool{a: true, b: true, c: true}
	for i := int64(100); i < 102; i++ {
		uid, _ := mustAlloc(t, d, taskScope(i), lo, hi, "e1")
		if seen[uid] {
			t.Fatalf("uid %d handed out twice in one epoch", uid)
		}
		seen[uid] = true
	}

	// Range exhausted: 20000 released, 20001-20004 active. Fail closed.
	_, _, err := d.allocateExecIdentity(ctx, taskScope(200), lo, hi, "e1", false)
	if !errors.Is(err, ErrExecIdentityExhausted) {
		t.Fatalf("exhausted range: %v", err)
	}
	if _, ok, _ := d.ExecIdentityForScope(ctx, taskScope(200)); ok {
		t.Fatal("exhaustion left an allocation behind")
	}
	// Scopes that already hold a uid keep working.
	if got, _ := mustAlloc(t, d, taskScope(100), lo, hi, "e1"); !seen[got] {
		t.Fatalf("existing scope after exhaustion: %d", got)
	}
}

// TestExecIdentityEpochs simulates restarts: a new handle on the same database
// in the same epoch, then in new epochs with a sweeper that reports not clean
// and one that reports clean.
func TestExecIdentityEpochs(t *testing.T) {
	d := execIDsDB(t)
	ctx := context.Background()
	const lo, hi = 21000, 21002
	a, _ := mustAlloc(t, d, taskScope(1), lo, hi, "e1")
	b, _ := mustAlloc(t, d, taskScope(2), lo, hi, "e1")
	if _, _, err := d.ReleaseExecIdentity(ctx, taskScope(2), "e1"); err != nil {
		t.Fatal(err)
	}

	// Restart in the same epoch (a server relaunch inside the container).
	d2, err := Open(dsnOf(t, d))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if got, ok, err := d2.ExecIdentityForScope(ctx, taskScope(1)); err != nil || !ok || got != a {
		t.Fatalf("allocation not persisted: %d %v %v", got, ok, err)
	}
	if list, err := d2.ReleasedExecIdentitiesBefore(ctx, "e1"); err != nil || len(list) != 0 {
		t.Fatalf("same epoch has sweep candidates: %v %v", list, err)
	}
	if ok, err := d2.MarkExecIdentityFree(ctx, b, "e1"); err != nil || ok {
		t.Fatalf("uid released in the current epoch freed: %v %v", ok, err)
	}

	// New epoch, sweep not clean (the P1a default): b stays released.
	cands, err := d2.ReleasedExecIdentitiesBefore(ctx, "e2")
	if err != nil || len(cands) != 1 || cands[0] != b {
		t.Fatalf("sweep candidates in e2: %v %v", cands, err)
	}
	// Not clean: nothing is marked free.
	c, _ := mustAlloc(t, d2, taskScope(3), lo, hi, "e2")
	if c == b || c == a {
		t.Fatalf("task 3 in e2 got %d (a=%d, released b=%d)", c, a, b)
	}
	if _, _, err := d2.allocateExecIdentity(ctx, taskScope(4), lo, hi, "e2", false); !errors.Is(err, ErrExecIdentityExhausted) {
		t.Fatalf("not-clean uid reused: %v", err)
	}
	rows, err := d2.ExecIdentities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.UID == b && (r.State != ExecIdentityReleased || r.ReleasedEpoch != "e1") {
			t.Fatalf("released row changed: %+v", r)
		}
		if r.UID == c && r.AllocatedEpoch != "e2" {
			t.Fatalf("allocated_epoch: %+v", r)
		}
	}

	// A later epoch whose sweep proves b clean: b becomes free and reusable.
	if ok, err := d2.MarkExecIdentityFree(ctx, b, "e3"); err != nil || !ok {
		t.Fatalf("mark free in e3: %v %v", ok, err)
	}
	got, fresh := mustAlloc(t, d2, taskScope(4), lo, hi, "e3")
	if got != b || !fresh {
		t.Fatalf("task 4 in e3 = %d, want the swept uid %d", got, b)
	}
	// Released again in e3: not reusable in e3.
	if _, _, err := d2.ReleaseExecIdentity(ctx, taskScope(4), "e3"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := d2.MarkExecIdentityFree(ctx, b, "e3"); ok {
		t.Fatal("uid released in e3 freed in e3")
	}

	if out, err := d2.RetainedExecIdentitiesOutside(ctx, 21001, 21002); err != nil || len(out) != 1 || out[0].UID != a {
		t.Fatalf("retained outside 21001-21002: %v %v (a=%d)", out, err, a)
	}
	// Draining and quarantined rows are retained too; released and free ones
	// are not.
	for _, state := range []string{ExecIdentityDraining, ExecIdentityQuarantined, ExecIdentityActive} {
		if _, err := d2.Exec(`UPDATE exec_identities SET state=$1, draining_at=now(), quarantined_at=now(), state_reason='test' WHERE uid=$2`, state, int64(a)); err != nil {
			t.Fatal(err)
		}
		if out, err := d2.RetainedExecIdentitiesOutside(ctx, 21001, 21002); err != nil || len(out) != 1 || out[0].UID != a || out[0].State != state {
			t.Fatalf("%s outside 21001-21002: %+v %v (a=%d)", state, out, err, a)
		}
	}
}

// dsnOf returns the DSN of the scratch database d is connected to.
func dsnOf(t *testing.T, d *DB) string {
	t.Helper()
	var name string
	if err := d.QueryRow(`SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return withDatabase(t, testDSN(t), name)
}

// TestExecIdentityConcurrentAllocation runs many allocations at once through
// two database handles (two servers on one database): every scope gets one uid,
// no uid is shared, and repeated calls for a scope agree.
func TestExecIdentityConcurrentAllocation(t *testing.T) {
	d := execIDsDB(t)
	d2, err := Open(dsnOf(t, d))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	ctx := context.Background()
	const scopes, callsPerScope = 40, 3
	type res struct {
		scope TargetScopeRef
		uid   uint32
		err   error
	}
	out := make(chan res, scopes*callsPerScope)
	var wg sync.WaitGroup
	for i := 0; i < scopes; i++ {
		s := taskScope(int64(i + 1))
		if i%2 == 1 {
			s = convScope(int64(i + 1))
		}
		for j := 0; j < callsPerScope; j++ {
			h := d
			if j%2 == 1 {
				h = d2
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				uid, _, err := h.allocateExecIdentity(ctx, s, 22000, 22999, "e1", false)
				out <- res{s, uid, err}
			}()
		}
	}
	wg.Wait()
	close(out)
	byScope := map[TargetScopeRef]uint32{}
	owner := map[uint32]TargetScopeRef{}
	for r := range out {
		if r.err != nil {
			t.Fatalf("allocate %+v: %v", r.scope, r.err)
		}
		if prev, ok := byScope[r.scope]; ok && prev != r.uid {
			t.Fatalf("scope %+v got %d and %d", r.scope, prev, r.uid)
		}
		byScope[r.scope] = r.uid
		if o, ok := owner[r.uid]; ok && o != r.scope {
			t.Fatalf("uid %d given to %+v and %+v", r.uid, o, r.scope)
		}
		owner[r.uid] = r.scope
	}
	if len(owner) != scopes {
		t.Fatalf("%d distinct uids for %d scopes", len(owner), scopes)
	}
	rows, err := d.ExecIdentities(ctx)
	if err != nil || len(rows) != scopes {
		t.Fatalf("rows: %d %v", len(rows), err)
	}
	for uid := uint32(22000); uid < 22000+scopes; uid++ {
		if _, ok := owner[uid]; !ok {
			t.Fatalf("allocation not monotonic: %d unused, owners %v", uid, owner)
		}
	}
}

func TestExecLayoutSetting(t *testing.T) {
	d := execIDsDB(t)
	s, err := d.ExecLayout()
	if err != nil || s.Set || s.VersionSet {
		t.Fatalf("fresh database: %+v %v", s, err)
	}
	if err := d.SetExecLayout(execid.LayoutPerTask, execid.KnownLayoutVersion); err != nil {
		t.Fatal(err)
	}
	s, err = d.ExecLayout()
	if err != nil || s != (execid.StoredLayout{Layout: "per-task", Set: true, Version: "1", VersionSet: true}) {
		t.Fatalf("after SetExecLayout: %+v %v", s, err)
	}
	plan, err := execid.PlanStartup(execid.StartupInput{Mode: execid.ModeOff, Stored: s, ExecDropEnabled: true})
	if err != nil || plan.Layout != execid.LayoutPerTask {
		t.Fatalf("plan from the stored layout: %+v %v", plan, err)
	}
	if err := d.SetExecLayout(execid.LayoutPerTask, execid.KnownLayoutVersion+1); err != nil {
		t.Fatal(err)
	}
	s, _ = d.ExecLayout()
	if _, err := execid.PlanStartup(execid.StartupInput{Mode: execid.ModeOff, Stored: s, ExecDropEnabled: true}); !errors.Is(err, execid.ErrRefused) {
		t.Fatalf("newer stored version: %v", err)
	}
}

// withDatabase returns dsn with its database name replaced.
func withDatabase(t *testing.T, dsn, name string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

func TestUnusedExecUIDsAndReleaseAll(t *testing.T) {
	d := execIDsDB(t)
	ctx := context.Background()
	mustAlloc(t, d, taskScope(1), 21000, 21004, "e1")
	mustAlloc(t, d, taskScope(2), 21000, 21004, "e1")
	got, err := d.UnusedExecUIDs(ctx, 21000, 21004, 2)
	if err != nil || fmt.Sprint(got) != "[21004 21003]" {
		t.Fatalf("unused uids: %v %v", got, err)
	}
	released, err := d.ReleaseAllExecIdentities(ctx, "e1")
	if err != nil || len(released) != 2 {
		t.Fatalf("release all: %v %v", released, err)
	}
	rows, _ := d.ExecIdentities(ctx)
	for _, r := range rows {
		if r.State != ExecIdentityReleased || r.ReleasedEpoch != "e1" {
			t.Fatalf("row after release all: %+v", r)
		}
	}
	// Released rows still count as used: the probe never borrows them, and a new
	// scope gets a never-used uid.
	if got, _ := d.UnusedExecUIDs(ctx, 21000, 21001, 2); len(got) != 0 {
		t.Fatalf("released uids offered as unused: %v", got)
	}
	if uid, _ := mustAlloc(t, d, taskScope(1), 21000, 21004, "e1"); uid != 21002 {
		t.Fatalf("allocation after release all: %d", uid)
	}
	if _, err := d.ReleaseAllExecIdentities(ctx, ""); err == nil {
		t.Fatal("release all without an epoch")
	}
}

// TestExecIdentityNeedsAnExistingScope: an invented task or conversation id gets
// no uid; a real one does, an archived task's row still counts (its restore
// takes a uid before the row is live again), and a deleted task's does not.
func TestExecIdentityNeedsAnExistingScope(t *testing.T) {
	d := execIDsDB(t)
	ctx := context.Background()
	const lo, hi = 23500, 23509
	for _, s := range []TargetScopeRef{taskScope(987654321), convScope(987654321)} {
		if _, _, err := d.AllocateExecIdentity(ctx, s, lo, hi, "e1"); !errors.Is(err, ErrExecIdentityNoScope) {
			t.Fatalf("allocate for invented %+v: %v", s, err)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM exec_identities`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows after invented scopes: %d %v", n, err)
	}
	task, err := d.CreateTask("exec identity scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := d.CreateConversation("agent", "exec identity scope", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []TargetScopeRef{taskScope(task.ID), convScope(conv.ID)} {
		if _, fresh, err := d.AllocateExecIdentity(ctx, s, lo, hi, "e1"); err != nil || !fresh {
			t.Fatalf("allocate for %+v: %v %v", s, fresh, err)
		}
		if _, _, err := d.ReleaseExecIdentity(ctx, s, "e1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`UPDATE tasks SET archived_at=now(), deleted_at=now() WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.AllocateExecIdentity(ctx, taskScope(task.ID), lo, hi, "e1"); err != nil {
		t.Fatalf("allocate for an archived task: %v", err)
	}
	if _, _, err := d.ReleaseExecIdentity(ctx, taskScope(task.ID), "e1"); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.AllocateExecIdentity(ctx, taskScope(task.ID), lo, hi, "e1"); !errors.Is(err, ErrExecIdentityNoScope) {
		t.Fatalf("allocate for a deleted task: %v", err)
	}
}
