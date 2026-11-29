//go:build unix

package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
)

func TestTargetScopeOf(t *testing.T) {
	for in, want := range map[agent.ExecScope]db.TargetScopeRef{
		{TaskID: 5}:                       {TaskID: 5},
		{TaskID: 5, SessionID: "conv-9"}:  {TaskID: 5},
		{SessionID: "conv-9"}:             {ConversationID: 9},
		{SessionID: "conv-0012"}:          {},
		{SessionID: "conv-"}:              {},
		{SessionID: "conv-x"}:             {},
		{SessionID: "chat-1"}:             {},
		{}:                                {},
		{SessionID: "conv-9/../../tasks"}: {},
	} {
		got, err := targetScopeOf(in)
		if (want == db.TargetScopeRef{}) != (err != nil) || got != want {
			t.Errorf("targetScopeOf(%+v) = %+v, %v; want %+v", in, got, err, want)
		}
	}
}

func TestShimPolicyCheck(t *testing.T) {
	shared := shimPolicy{legacyUID: 10001, legacyGID: 10001, legacySet: true}
	perTask := shimPolicy{perTask: true, rng: execid.UIDRange{Low: 20000, High: 29999}, legacyUID: 10001, legacyGID: 10001, legacySet: true, homes: "/d/exec-homes", tmps: "/d/exec-tmp"}
	cases := []struct {
		name     string
		p        shimPolicy
		uid, gid int
		bash     bool
		refused  string
	}{
		{"shared legacy bash", shared, 10001, 10001, true, ""},
		{"shared other id", shared, 20000, 20000, false, "shared layout"},
		{"root", shared, 0, 0, true, "root"},
		{"per-task task bash", perTask, 20005, 20005, true, ""},
		{"per-task task drop", perTask, 29999, 29999, false, ""},
		{"per-task gid != uid", perTask, 20005, 20006, false, "gid = uid"},
		{"per-task above", perTask, 30000, 30000, false, "outside"},
		{"per-task below", perTask, 19999, 19999, true, "outside"},
		{"per-task legacy drop", perTask, 10001, 10001, false, ""},
		{"per-task legacy bash", perTask, 10001, 10001, true, "outside"},
		{"per-task root", perTask, 0, 0, false, "root"},
		{"per-task huge", perTask, 1 << 40, 1 << 40, false, "outside"},
	}
	for _, c := range cases {
		err := c.p.check(c.uid, c.gid, c.bash)
		if c.refused == "" && err != nil || c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused)) {
			t.Errorf("%s: %v, want refusal %q", c.name, err, c.refused)
		}
	}
	env := strings.Join(perTask.dirEnv(20005), " ")
	if env != "HOME=/d/exec-homes/20005 XDG_CACHE_HOME=/d/exec-homes/20005/.cache TMPDIR=/d/exec-tmp/20005" {
		t.Errorf("per-task dir env: %s", env)
	}
}

func TestShimPolicyFromEnv(t *testing.T) {
	t.Setenv(envExecLegacy, "10001:10001")
	t.Setenv(envExecLayout, "")
	if p, err := shimPolicyFromEnv(); err != nil || p.perTask || !p.legacySet {
		t.Fatalf("shared: %+v %v", p, err)
	}
	t.Setenv(envExecLayout, "per-task")
	t.Setenv(envExecUIDRange, "")
	if _, err := shimPolicyFromEnv(); err == nil {
		t.Fatal("per-task without a range")
	}
	t.Setenv(envExecUIDRange, "20000-29999")
	t.Setenv(envExecHomes, "relative")
	t.Setenv(envExecTmps, "/d/tmp")
	if _, err := shimPolicyFromEnv(); err == nil {
		t.Fatal("per-task with a relative home root")
	}
	t.Setenv(envExecHomes, "/d/homes")
	if p, err := shimPolicyFromEnv(); err != nil || !p.perTask || p.rng.Low != 20000 {
		t.Fatalf("per-task: %+v %v", p, err)
	}
	t.Setenv(envExecLayout, "bogus")
	if _, err := shimPolicyFromEnv(); err == nil {
		t.Fatal("unknown layout accepted")
	}
	t.Setenv(envExecLayout, "")
	t.Setenv(envExecLegacy, "x")
	if _, err := shimPolicyFromEnv(); err == nil {
		t.Fatal("malformed legacy id accepted")
	}
}

// TestRevertLayoutRefusesWhileAServerRuns: revert-layout takes the instance lock
// before anything else and fails fast while a server holds it.
func TestRevertLayoutRefusesWhileAServerRuns(t *testing.T) {
	m := isolationTestManager(t)
	ctx := context.Background()
	if err := m.pg.SetExecLayout(execid.LayoutPerTask, execid.KnownLayoutVersion); err != nil {
		t.Fatal(err)
	}
	server, err := m.pg.HoldServerLock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = RevertTaskLayout(ctx, m.pg, execid.ModeOff, testExecPriv, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "a server is running") {
		t.Fatalf("revert-layout while a server runs: %v", err)
	}
	if err := server.Release(); err != nil {
		t.Fatal(err)
	}
	// Past the lock now (as non-root it then fails at the first chown).
	if err := RevertTaskLayout(ctx, m.pg, execid.ModeOff, testExecPriv, t.TempDir()); err != nil && strings.Contains(err.Error(), "a server is running") {
		t.Fatalf("revert-layout after the server stopped: %v", err)
	}
}

func execIdentityRows(t *testing.T, m *Manager) int {
	t.Helper()
	var n int
	if err := m.pg.QueryRow(`SELECT count(*) FROM exec_identities`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestInventedScopesGetNoUID: exec_identities has no foreign key, so every way to
// a uid checks its scope first. The shared browser API answers 404 for an invented
// task or conversation before allocating; EnsureTaskIdentity (the database) and the
// task paths (admission, engine, chat: ensureTaskIdentity) refuse them too.
func TestInventedScopesGetNoUID(t *testing.T) {
	m := isolationTestManager(t)
	ctx := context.Background()
	iso, err := ResolveTaskIsolation(ctx, m.pg, TaskIsolationOptions{Mode: "audit", UIDRange: "23100-23109", Priv: testExecPriv, Epoch: "test-e1"})
	if err != nil {
		t.Fatal(err)
	}
	m.SetTaskIsolation(iso)
	// The per-task layout in force, so the browser would allocate (and prepare
	// directories) for any scope that got past the check.
	m.identities.layout = &taskLayout{dataDir: t.TempDir(), legacy: testExecPriv, rng: iso.Range, m: m}
	s := &Server{m: m, execPriv: testExecPriv, ctx: ctx, browser: newSharedBrowser(ctx, sharedBrowserConfig{})}
	for _, body := range []string{`{"task_id": 987654321}`, `{"session_id": "conv-987654321"}`} {
		w := httptest.NewRecorder()
		s.browserStart(w, httptest.NewRequest(http.MethodPost, "/api/browser/start", bytes.NewBufferString(body)))
		if w.Code != 404 || !strings.Contains(w.Body.String(), "not found") {
			t.Fatalf("browser start with %s: HTTP %d %s", body, w.Code, w.Body.String())
		}
	}
	if n := execIdentityRows(t, m); n != 0 {
		t.Fatalf("%d uid(s) allocated for invented scopes", n)
	}

	for _, scope := range []db.TargetScopeRef{{TaskID: 987654321}, {ConversationID: 987654321}} {
		if _, _, err := m.EnsureTaskIdentity(ctx, scope); !errors.Is(err, db.ErrExecIdentityNoScope) {
			t.Fatalf("EnsureTaskIdentity(%+v): %v", scope, err)
		}
	}
	if err := m.ensureTaskIdentity(ctx, "987654321"); err == nil || !strings.Contains(err.Error(), "not a live task") {
		t.Fatalf("ensureTaskIdentity of an invented task: %v", err)
	}
	// A real task that was deleted gets none either.
	task, err := m.CreateTask("invented scopes", "deleted", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := m.ensureTaskIdentity(ctx, task.ID); err == nil {
		t.Fatal("ensureTaskIdentity of a deleted task")
	}
	if _, _, err := m.EnsureTaskIdentity(ctx, db.TargetScopeRef{TaskID: mustTaskID(t, task.ID)}); !errors.Is(err, db.ErrExecIdentityNoScope) {
		t.Fatalf("EnsureTaskIdentity of a deleted task: %v", err)
	}
	if n := execIdentityRows(t, m); n != 0 {
		t.Fatalf("%d uid(s) allocated for invented or deleted scopes", n)
	}
}
