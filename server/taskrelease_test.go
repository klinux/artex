package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// fakeSteps records the release steps run and fails the ones in fail.
type fakeSteps struct {
	mu    sync.Mutex
	ran   []string
	fail  map[string]error
	clean map[uint32]bool // sweeper verdicts
	swept [][]uint32
}

func (f *fakeSteps) step(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ran = append(f.ran, name)
	return f.fail[name]
}

func (f *fakeSteps) Sweep(_ context.Context, uids []uint32) (map[uint32]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.swept = append(f.swept, uids)
	return f.clean, nil
}

func (f *fakeSteps) steps() releaseSteps {
	return releaseSteps{
		reap:  func(uint32) error { return f.step(releaseStepReap) },
		ipc:   func(context.Context, uint32) error { return f.step(releaseStepIPC) },
		files: func(context.Context, *taskLayout, db.TargetScopeRef, uint32) error { return f.step(releaseStepFiles) },
		fault: func(step string, _ uint32) error {
			if step == releaseStepRecord {
				return f.step(step)
			}
			return nil
		},
		sweeper:       f,
		withoutLayout: true,
	}
}

func (f *fakeSteps) ranSteps() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.ran, ",")
}

// releaseTestManager is an audit-mode Manager with fake release steps, a task
// and a conversation.
func releaseTestManager(t *testing.T, rng string) (*Manager, *fakeSteps, db.TargetScopeRef, db.TargetScopeRef) {
	t.Helper()
	m := isolationTestManager(t)
	iso, err := ResolveTaskIsolation(context.Background(), m.pg, TaskIsolationOptions{Mode: "audit", UIDRange: rng, Priv: testExecPriv, Epoch: "rel-e1"})
	if err != nil {
		t.Fatal(err)
	}
	m.SetTaskIsolation(iso)
	f := &fakeSteps{fail: map[string]error{}}
	m.identities.release = f.steps()
	task, err := m.CreateTask("release", "release a uid", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	conv, err := m.pg.CreateConversation("agent", "release", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteConversation(conv.ID) })
	return m, f, db.TargetScopeRef{TaskID: mustTaskID(t, task.ID)}, db.TargetScopeRef{ConversationID: conv.ID}
}

func identityRow(t *testing.T, m *Manager, uid uint32) db.ExecIdentity {
	t.Helper()
	r, ok, err := m.pg.ExecIdentityByUID(context.Background(), uid)
	if err != nil || !ok {
		t.Fatalf("row of uid %d: %v %v", uid, ok, err)
	}
	return r
}

func mustEnsure(t *testing.T, m *Manager, s db.TargetScopeRef) uint32 {
	t.Helper()
	id, ok, err := m.EnsureTaskIdentity(context.Background(), s)
	if err != nil || !ok {
		t.Fatalf("EnsureTaskIdentity(%+v): %v %v", s, ok, err)
	}
	return id.UID
}

// TestReleaseRefusesTheScopeWhileDraining: from the moment the release begins,
// neither the lookup nor any allocation path hands the scope a uid; after it the
// scope gets a fresh one, never the released uid.
func TestReleaseRefusesTheScopeWhileDraining(t *testing.T) {
	m, f, task, conv := releaseTestManager(t, "23100-23109")
	ctx := context.Background()
	uid := mustEnsure(t, m, task)
	convUID := mustEnsure(t, m, conv)

	rel, err := m.beginScopeRelease(ctx, task, "task deleted")
	if err != nil {
		t.Fatal(err)
	}
	if r := identityRow(t, m, uid); r.State != db.ExecIdentityDraining || r.Reason != "task deleted" {
		t.Fatalf("row after begin: %+v", r)
	}
	if _, ok := m.TaskIdentity(task); ok {
		t.Fatal("TaskIdentity of a draining scope")
	}
	if _, _, err := m.EnsureTaskIdentity(ctx, task); !errors.Is(err, db.ErrExecIdentityDraining) {
		t.Fatalf("EnsureTaskIdentity while draining: %v", err)
	}
	if err := m.adoptScopeFiles(ctx, task); err != nil {
		t.Fatalf("adoptScopeFiles without the per-task layout: %v", err)
	}
	if _, err := m.beginScopeRelease(ctx, task, "again"); !errors.Is(err, db.ErrExecIdentityDraining) {
		t.Fatalf("a second release of the scope: %v", err)
	}
	// Other scopes are untouched.
	if got := mustEnsure(t, m, conv); got != convUID {
		t.Fatalf("conversation uid changed: %d", got)
	}
	if err := rel.finish(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.ranSteps(); got != "reap,ipc,files,record" {
		t.Fatalf("steps: %s", got)
	}
	if r := identityRow(t, m, uid); r.State != db.ExecIdentityReleased || r.ReleasedEpoch != "rel-e1" {
		t.Fatalf("row after finish: %+v", r)
	}
	again := mustEnsure(t, m, task)
	if again == uid {
		t.Fatalf("the released uid %d was handed out again", uid)
	}
}

// TestReleaseFailureQuarantines: a failure in each step leaves the uid
// quarantined with the step and error as reason; every allocation path refuses
// the scope (admission, archive restore, browser start); a retry completes the
// release, and the scope then gets a fresh uid.
func TestReleaseFailureQuarantines(t *testing.T) {
	for _, step := range []string{releaseStepReap, releaseStepIPC, releaseStepFiles, releaseStepRecord} {
		t.Run(step, func(t *testing.T) {
			m, f, task, _ := releaseTestManager(t, "23200-23209")
			ctx := context.Background()
			uid := mustEnsure(t, m, task)
			f.fail[step] = errors.New("simulated " + step + " failure")
			err := m.releaseScopeIdentity(ctx, task, "task archived", nil)
			if err == nil || !strings.Contains(err.Error(), "quarantined") {
				t.Fatalf("release with a failing %s: %v", step, err)
			}
			r := identityRow(t, m, uid)
			if r.State != db.ExecIdentityQuarantined || r.Reason != step+": simulated "+step+" failure" || r.TaskID != task.TaskID {
				t.Fatalf("row: %+v", r)
			}
			// The steps after the failed one did not run.
			if got := f.ranSteps(); !strings.HasSuffix(got, step) {
				t.Fatalf("steps after a failing %s: %s", step, got)
			}
			if _, _, err := m.EnsureTaskIdentity(ctx, task); !errors.Is(err, db.ErrExecIdentityQuarantined) || !strings.Contains(err.Error(), "simulated") {
				t.Fatalf("admission of a quarantined scope: %v", err)
			}
			if err := m.ensureTaskIdentity(ctx, strconv.FormatInt(task.TaskID, 10)); !errors.Is(err, db.ErrExecIdentityQuarantined) {
				t.Fatalf("task admission of a quarantined scope: %v", err)
			}
			// The archive restore and /api/browser/start allocate through
			// EnsureTaskIdentity; with the per-task layout adoptScopeFiles and
			// execPrivForScope(allocate) call it (see the root test).
			if _, ok := m.TaskIdentity(task); ok {
				t.Fatal("TaskIdentity of a quarantined scope")
			}
			// Still failing: the retry leaves it quarantined, one more attempt.
			if err := m.retryQuarantinedIdentity(ctx, uid, "test", nil); err == nil {
				t.Fatal("retry with the step still failing")
			}
			if r := identityRow(t, m, uid); r.State != db.ExecIdentityQuarantined || r.ReleaseAttempts != 2 {
				t.Fatalf("row after a failed retry: %+v", r)
			}
			delete(f.fail, step)
			if err := m.retryQuarantinedIdentity(ctx, uid, "test", nil); err != nil {
				t.Fatalf("retry: %v", err)
			}
			if r := identityRow(t, m, uid); r.State != db.ExecIdentityReleased || r.Reason != "" {
				t.Fatalf("row after the retry: %+v", r)
			}
			if err := m.retryQuarantinedIdentity(ctx, uid, "test", nil); err == nil {
				t.Fatal("retry of a released uid")
			}
			if got := mustEnsure(t, m, task); got == uid {
				t.Fatal("the quarantined uid was handed out again")
			}
		})
	}
}

// TestReleaseStopAndJoinWaits: the reap and the cleanup run only after the
// scope's work has returned, here a long-running process the stop waits for; a
// stop that fails (its work does not end) quarantines the uid and runs no step.
func TestReleaseStopAndJoinWaits(t *testing.T) {
	m, f, task, conv := releaseTestManager(t, "23300-23309")
	ctx := context.Background()
	mustEnsure(t, m, task)
	proc := exec.Command("sleep", "0.4")
	if err := proc.Start(); err != nil {
		t.Skipf("no sleep: %v", err)
	}
	var exited time.Time
	var reapedAt time.Time
	inner := m.identities.release.reap
	m.identities.release.reap = func(uid uint32) error {
		reapedAt = time.Now()
		return inner(uid)
	}
	stop := func(context.Context) error {
		// The stop of a task: cancel its run, then join it (here: the process).
		err := proc.Wait()
		exited = time.Now()
		return err
	}
	start := time.Now()
	if err := m.releaseScopeIdentity(ctx, task, "task deleted", stop); err != nil {
		t.Fatal(err)
	}
	if exited.IsZero() || reapedAt.Before(exited) || exited.Sub(start) < 300*time.Millisecond {
		t.Fatalf("reap at %v, process exited at %v (start %v)", reapedAt, exited, start)
	}
	if proc.ProcessState == nil || !proc.ProcessState.Exited() {
		t.Fatal("the release did not wait for the process")
	}

	convUID := mustEnsure(t, m, conv)
	before := f.ranSteps()
	err := m.releaseScopeIdentity(ctx, conv, "conversation deleted", func(context.Context) error {
		return errors.New("its chat run did not stop: context deadline exceeded")
	})
	if err == nil {
		t.Fatal("release with a failing stop")
	}
	if f.ranSteps() != before {
		t.Fatalf("steps ran after a failed stop: %s", f.ranSteps())
	}
	if r := identityRow(t, m, convUID); r.State != db.ExecIdentityQuarantined || !strings.HasPrefix(r.Reason, "stop: its chat run did not stop") {
		t.Fatalf("row after a failed stop: %+v", r)
	}
}

// TestServerConversationStopWaitsForTheRun: the conversation delete's stop waits
// until the chat run has returned, and gives up (an error) when it does not.
func TestServerConversationStopWaitsForTheRun(t *testing.T) {
	s := &Server{chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
	key := s.convBusyKey(42)
	cancelled := make(chan struct{})
	s.chatBusy[key] = true
	s.chatCancel[key] = func(error) { close(cancelled) }
	done := make(chan error, 1)
	go func() { done <- s.stopConversationWork(context.Background(), 42) }()
	<-cancelled
	select {
	case err := <-done:
		t.Fatalf("the stop returned while the run was busy: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	s.chatMu.Lock()
	delete(s.chatBusy, key)
	s.chatMu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stop did not return after the run ended")
	}
	s.chatBusy[key] = true
	s.chatCancel[key] = func(error) {}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := s.stopConversationWork(ctx, 42); err == nil {
		t.Fatal("the stop of a run that never ends succeeded")
	}
}

// TestIdentityMaintenanceAtStartup: a release the previous server left draining
// is quarantined at the next start and retried with the quarantined ones; the
// sweep frees only what the sweeper proves clean.
func TestIdentityMaintenanceAtStartup(t *testing.T) {
	m, f, task, conv := releaseTestManager(t, "23400-23409")
	ctx := context.Background()
	taskUID := mustEnsure(t, m, task)
	convUID := mustEnsure(t, m, conv)
	if _, err := m.beginScopeRelease(ctx, task, "task deleted"); err != nil {
		t.Fatal(err) // the server "crashes" here: the row stays draining
	}
	f.fail[releaseStepIPC] = errors.New("shm segment of another owner")
	if err := m.releaseScopeIdentity(ctx, conv, "conversation deleted", nil); err == nil {
		t.Fatal("conversation release with a failing ipc step")
	}
	delete(f.fail, releaseStepIPC)

	// Restart in the same epoch.
	m2 := &Manager{pg: m.pg}
	iso, err := ResolveTaskIsolation(ctx, m.pg, TaskIsolationOptions{Mode: "audit", UIDRange: "23400-23409", Priv: testExecPriv, Epoch: "rel-e1"})
	if err != nil {
		t.Fatal(err)
	}
	m2.SetTaskIsolation(iso)
	f2 := &fakeSteps{fail: map[string]error{releaseStepFiles: errors.New("inode left in /var/tmp")}}
	m2.identities.release = f2.steps()
	if r := identityRow(t, m2, taskUID); r.State != db.ExecIdentityQuarantined || !strings.Contains(r.Reason, "stopped before the release finished") {
		t.Fatalf("stale draining row after the start: %+v", r)
	}
	if _, _, err := m2.EnsureTaskIdentity(ctx, task); !errors.Is(err, db.ErrExecIdentityQuarantined) {
		t.Fatalf("admission before the retry: %v", err)
	}
	m2.RunIdentityMaintenance(ctx)
	for _, uid := range []uint32{taskUID, convUID} {
		if r := identityRow(t, m2, uid); r.State != db.ExecIdentityQuarantined || !strings.Contains(r.Reason, "inode left in /var/tmp") {
			t.Fatalf("uid %d after a failing start-up retry: %+v", uid, r)
		}
	}
	delete(f2.fail, releaseStepFiles)
	m2.RunIdentityMaintenance(ctx)
	for _, uid := range []uint32{taskUID, convUID} {
		if r := identityRow(t, m2, uid); r.State != db.ExecIdentityReleased {
			t.Fatalf("uid %d after the start-up retry: %+v", uid, r)
		}
	}

	// A new epoch: the sweeper proves only the task's uid clean.
	m3 := &Manager{pg: m.pg}
	iso3, err := ResolveTaskIsolation(ctx, m.pg, TaskIsolationOptions{Mode: "audit", UIDRange: "23400-23409", Priv: testExecPriv, Epoch: "rel-e2"})
	if err != nil {
		t.Fatal(err)
	}
	m3.SetTaskIsolation(iso3)
	f3 := &fakeSteps{clean: map[uint32]bool{taskUID: true}}
	m3.identities.release = f3.steps()
	m3.RunIdentityMaintenance(ctx)
	if len(f3.swept) != 1 || len(f3.swept[0]) != 2 {
		t.Fatalf("sweep candidates: %v", f3.swept)
	}
	if r := identityRow(t, m3, taskUID); r.State != db.ExecIdentityFree {
		t.Fatalf("clean uid not freed: %+v", r)
	}
	if r := identityRow(t, m3, convUID); r.State != db.ExecIdentityReleased {
		t.Fatalf("unclean uid freed: %+v", r)
	}
}

// TestExecIdentityAPI lists the identities with their reason and retries a
// quarantined one.
func TestExecIdentityAPI(t *testing.T) {
	m, f, task, _ := releaseTestManager(t, "23500-23509")
	s := &Server{m: m, chatBusy: map[string]bool{}, engine: &Engine{}}
	ctx := context.Background()
	uid := mustEnsure(t, m, task)
	f.fail[releaseStepReap] = errors.New("uid 23500 still has processes after the reap: [77]")
	_ = m.releaseScopeIdentity(ctx, task, "task deleted", nil)

	rec := httptest.NewRecorder()
	s.listExecIdentities(rec, httptest.NewRequest("GET", "/api/isolation/identities?state=quarantined", nil))
	var list struct {
		Enabled     bool               `json:"enabled"`
		Quarantined int                `json:"quarantined"`
		Identities  []ExecIdentityView `json:"identities"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != 200 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if !list.Enabled || list.Quarantined != 1 || len(list.Identities) != 1 || list.Identities[0].UID != uid ||
		!strings.Contains(list.Identities[0].Reason, "still has processes") || list.Identities[0].QuarantinedAt == 0 {
		t.Fatalf("list: %+v", list)
	}

	retry := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, nil)
		req.SetPathValue("uid", strings.Split(path, "/")[4])
		rec := httptest.NewRecorder()
		s.retryExecIdentity(rec, req)
		return rec
	}
	if rec := retry("/api/isolation/identities/23500/retry"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "quarantined") {
		t.Fatalf("retry still failing: %d %s", rec.Code, rec.Body)
	}
	delete(f.fail, releaseStepReap)
	// The task still "runs" in this process: the retry refuses, the uid stays
	// quarantined.
	s.chatBusy[strconv.FormatInt(task.TaskID, 10)] = true
	if rec := retry("/api/isolation/identities/23500/retry"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "pause it") {
		t.Fatalf("retry of a running task: %d %s", rec.Code, rec.Body)
	}
	delete(s.chatBusy, strconv.FormatInt(task.TaskID, 10))
	if rec := retry("/api/isolation/identities/23500/retry"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"state":"released"`) {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body)
	}
	if rec := retry("/api/isolation/identities/23599/retry"); rec.Code != http.StatusNotFound {
		t.Fatalf("retry of an unknown uid: %d %s", rec.Code, rec.Body)
	}
	if rec := retry("/api/isolation/identities/x/retry"); rec.Code != http.StatusBadRequest {
		t.Fatalf("retry of a bad uid: %d", rec.Code)
	}
}
