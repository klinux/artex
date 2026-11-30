package server

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
)

// isolationTestManager opens a Manager and clears every trace of task
// isolation (layout settings, exec_identities) before and after the test, so
// tests of the shared server database do not see each other's allocations.
func isolationTestManager(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	clean := func() {
		_, _ = m.pg.Exec(`DELETE FROM exec_identities`)
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, execid.SettingLayout, execid.SettingLayoutVersion)
	}
	clean()
	t.Cleanup(func() {
		clean()
		m.Close()
	})
	return m
}

var testExecPriv = ExecPrivilege{Enabled: true, UID: DefaultExecUID, GID: DefaultExecGID}

func TestResolveTaskIsolationOffIsInert(t *testing.T) {
	m := isolationTestManager(t)
	ctx := context.Background()
	for _, raw := range []string{"", "off", "OFF"} {
		iso, err := ResolveTaskIsolation(ctx, m.pg, TaskIsolationOptions{Mode: raw, UIDRange: "garbage", Priv: testExecPriv})
		if err != nil {
			t.Fatalf("mode %q: %v", raw, err)
		}
		if iso.Mode != execid.ModeOff || iso.Layout != execid.LayoutShared || iso.Identities || iso.MigrationDeferred {
			t.Fatalf("mode %q: %+v", raw, iso)
		}
		m.SetTaskIsolation(iso)
		if m.TaskIdentitiesEnabled() {
			t.Fatal("identities enabled with the flag off")
		}
		if _, ok, err := m.EnsureTaskIdentity(ctx, db.TargetScopeRef{TaskID: 1}); ok || err != nil {
			t.Fatalf("EnsureTaskIdentity with the flag off: %v %v", ok, err)
		}
		if err := m.ensureTaskIdentity(ctx, "1"); err != nil {
			t.Fatal(err)
		}
		if _, ok := m.TaskIdentity(db.TargetScopeRef{TaskID: 1}); ok {
			t.Fatal("TaskIdentity with the flag off")
		}
	}
	// Off writes nothing: no layout setting, no allocation.
	if s, err := m.pg.ExecLayout(); err != nil || s.Set || s.VersionSet {
		t.Fatalf("layout written with the flag off: %+v %v", s, err)
	}
	if rows, err := m.pg.ExecIdentities(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("identities with the flag off: %v %v", rows, err)
	}
	// A Manager that never got SetTaskIsolation is off too.
	bare := &Manager{pg: m.pg}
	if bare.TaskIdentitiesEnabled() || bare.TaskIsolation().Mode != execid.ModeOff {
		t.Fatal("zero Manager is not off")
	}
	if err := bare.ensureTaskIdentity(ctx, "not-a-number"); err != nil {
		t.Fatal(err)
	}
}

// TestTaskIsolationBuildAllowsOnDefaultOff: this build accepts an explicit
// `on` (the pre-`on` checklist is complete) but the default stays off.
func TestTaskIsolationBuildAllowsOnDefaultOff(t *testing.T) {
	if !isolationEnforcementAvailable {
		t.Fatal("the build must accept an explicit ARTEX_TASK_ISOLATION=on")
	}
	if m, err := execid.ParseMode(""); err != nil || m != execid.ModeOff {
		t.Fatalf("the default mode must stay off: %q %v", m, err)
	}
}

// TestResolveTaskIsolationOnAccepted: an explicit `on` resolves to the
// per-task layout with identities (a shared layout is migrated).
func TestResolveTaskIsolationOnAccepted(t *testing.T) {
	m := isolationTestManager(t)
	iso, err := ResolveTaskIsolation(context.Background(), m.pg, TaskIsolationOptions{Mode: "on", Priv: testExecPriv, Epoch: "test-epoch"})
	if err != nil {
		t.Fatal(err)
	}
	if iso.Mode != execid.ModeOn || iso.Layout != execid.LayoutPerTask || !iso.Identities || !iso.Migrate {
		t.Fatalf("on: %+v", iso)
	}
}

func TestResolveTaskIsolationRefusals(t *testing.T) {
	m := isolationTestManager(t)
	ctx := context.Background()
	opts := func(mode, rng string) TaskIsolationOptions {
		return TaskIsolationOptions{Mode: mode, UIDRange: rng, Priv: testExecPriv, Epoch: "test-epoch"}
	}
	for name, c := range map[string]struct {
		o   TaskIsolationOptions
		msg string
	}{
		"typo":               {opts("enforce", ""), "want off, audit or on"},
		"audit without drop": {TaskIsolationOptions{Mode: "audit", Epoch: "e"}, "privilege drop"},
		"bad range":          {opts("audit", "20000"), "LOW-HIGH"},
		"range over 16 bits": {opts("audit", "60000-70000"), "below 65534"},
		"range has executor": {opts("audit", "10000-10010"), "reserved id 10001"},
	} {
		if _, err := ResolveTaskIsolation(ctx, m.pg, c.o); err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: %v, want an error containing %q", name, err, c.msg)
		}
	}

	// A layout written by a newer binary is refused in every mode.
	if err := m.pg.SetExecLayout(execid.LayoutPerTask, execid.KnownLayoutVersion+1); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"off", "audit"} {
		if _, err := ResolveTaskIsolation(ctx, m.pg, opts(mode, "")); !errors.Is(err, execid.ErrRefused) {
			t.Errorf("newer layout, mode %s: %v", mode, err)
		}
	}
	if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, execid.SettingLayout, execid.SettingLayoutVersion); err != nil {
		t.Fatal(err)
	}

	// An active uid outside a narrowed range is refused.
	held, err := m.CreateTask("isolation range", "hold a uid", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(held.ID, DeleteTaskOptions{}) }()
	if _, _, err := m.pg.AllocateExecIdentity(ctx, db.TargetScopeRef{TaskID: mustTaskID(t, held.ID)}, 24000, 24010, "test-epoch"); err != nil {
		t.Fatal(err)
	}
	// Active, draining and quarantined uids are retained (each may still have
	// processes); a released one is not.
	for _, state := range []string{db.ExecIdentityActive, db.ExecIdentityDraining, db.ExecIdentityQuarantined} {
		if _, err := m.pg.Exec(`UPDATE exec_identities SET state=$1, draining_at=now(), quarantined_at=now(), state_reason='test' WHERE uid=24000`, state); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveTaskIsolation(ctx, m.pg, opts("audit", "24001-24010")); err == nil || !strings.Contains(err.Error(), "outside") || !strings.Contains(err.Error(), "24000 ("+state+")") {
			t.Fatalf("narrowed range, uid %s: %v", state, err)
		}
		if _, err := ResolveTaskIsolation(ctx, m.pg, opts("audit", "24000-24010")); err != nil {
			t.Fatalf("range keeping the %s uid: %v", state, err)
		}
	}
	if _, err := m.pg.Exec(`UPDATE exec_identities SET state='released', released_epoch='test-epoch' WHERE uid=24000`); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveTaskIsolation(ctx, m.pg, opts("audit", "24001-24010")); err != nil {
		t.Fatalf("narrowed range past a released uid: %v", err)
	}
}

type cleanSweeper struct{ checked []uint32 }

func (s *cleanSweeper) Sweep(_ context.Context, uids []uint32) (map[uint32]bool, error) {
	clean := map[uint32]bool{}
	for _, uid := range uids {
		s.checked = append(s.checked, uid)
		clean[uid] = true
	}
	return clean, nil
}

func TestTaskIdentityAuditAllocates(t *testing.T) {
	m := isolationTestManager(t)
	ctx := context.Background()
	o := TaskIsolationOptions{Mode: "audit", UIDRange: "23000-23002", Priv: testExecPriv, Epoch: "test-e1"}
	iso, err := ResolveTaskIsolation(ctx, m.pg, o)
	if err != nil {
		t.Fatal(err)
	}
	// The first audit start migrates to the per-task layout (P1b): the plan asks
	// for the migration, which ApplyTaskLayout performs and only then persists.
	if iso.Mode != execid.ModeAudit || iso.Layout != execid.LayoutPerTask || !iso.Identities || iso.MigrationDeferred || !iso.Migrate || iso.Range != (execid.UIDRange{Low: 23000, High: 23002}) {
		t.Fatalf("audit start-up: %+v", iso)
	}
	if s, _ := m.pg.ExecLayout(); s.Set {
		t.Fatalf("layout persisted before the migration ran: %+v", s)
	}
	if !strings.Contains(iso.String(), "layout_migration=pending") {
		t.Fatalf("log line: %s", iso)
	}
	m.SetTaskIsolation(iso)

	task, err := m.CreateTask("isolation identity", "allocate a uid", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	scope := db.TargetScopeRef{TaskID: taskID}
	if _, ok := m.TaskIdentity(scope); ok {
		t.Fatal("TaskIdentity allocated")
	}
	if err := m.ensureTaskIdentity(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	id, ok := m.TaskIdentity(scope)
	if !ok || id != (execid.Identity{UID: 23000, GID: 23000}) {
		t.Fatalf("task identity: %+v %v", id, ok)
	}
	var convs [2]int64
	for i := range convs {
		c, err := m.pg.CreateConversation("agent", "isolation identity", nil)
		if err != nil {
			t.Fatal(err)
		}
		convs[i] = c.ID
		defer func() { _ = m.pg.DeleteConversation(c.ID) }()
	}
	conv, ok, err := m.EnsureTaskIdentity(ctx, db.TargetScopeRef{ConversationID: convs[0]})
	if err != nil || !ok || conv.UID != 23001 {
		t.Fatalf("conversation identity: %+v %v %v", conv, ok, err)
	}

	// Restart in the same epoch: the allocation comes back from the database.
	m2 := &Manager{pg: m.pg}
	iso2, err := ResolveTaskIsolation(ctx, m.pg, o)
	if err != nil {
		t.Fatal(err)
	}
	m2.SetTaskIsolation(iso2)
	if got, ok := m2.TaskIdentity(scope); !ok || got != id {
		t.Fatalf("after restart: %+v %v", got, ok)
	}

	// Exhaustion fails closed: admission and the engine refuse the task.
	if _, _, err := m.EnsureTaskIdentity(ctx, db.TargetScopeRef{ConversationID: convs[1]}); err != nil {
		t.Fatal(err)
	}
	other, err := m.CreateTask("isolation exhausted", "no uid left", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(other.ID, DeleteTaskOptions{}) }()
	s := newAdmissionTestServer(m, nil)
	s.ctx = context.Background()
	if _, err := s.admitTask(other, "bootstrap"); err == nil || !errors.Is(err, db.ErrExecIdentityExhausted) {
		t.Fatalf("admission with the range exhausted: %v", err)
	}
	s.engine.Run(ctx, other)
	if s.engine.Started(other.ID) {
		t.Fatal("engine started a task without an executor uid")
	}
	if _, _, err := s.startTaskChat(other, taskChatTurn{Message: "hi"}); !errors.Is(err, db.ErrExecIdentityExhausted) {
		t.Fatalf("task chat with the range exhausted: %v", err)
	}

	// A new epoch with a sweeper that proves the released uid clean frees it.
	if uid, _, err := m.pg.BeginExecIdentityRelease(ctx, db.TargetScopeRef{ConversationID: convs[1]}, "test"); err != nil {
		t.Fatal(err)
	} else if err := m.pg.CompleteExecIdentityRelease(ctx, uid, "test-e1"); err != nil {
		t.Fatal(err)
	}
	sw := &cleanSweeper{}
	o.Epoch, o.Sweeper = "test-e2", sw
	iso3, err := ResolveTaskIsolation(ctx, m.pg, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(sw.checked) != 1 || sw.checked[0] != 23002 {
		t.Fatalf("sweep candidates: %v", sw.checked)
	}
	m3 := &Manager{pg: m.pg}
	m3.SetTaskIsolation(iso3)
	if _, _, err := m3.EnsureTaskIdentity(ctx, db.TargetScopeRef{TaskID: mustTaskID(t, other.ID)}); err != nil {
		t.Fatalf("allocation after the sweep: %v", err)
	}
	if got, _ := m3.TaskIdentity(db.TargetScopeRef{TaskID: mustTaskID(t, other.ID)}); got.UID != 23002 {
		t.Fatalf("swept uid not reused in the new epoch: %+v", got)
	}
}
