//go:build linux

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
	actool "github.com/Autumn-27/norma/tool"
)

// Root tests of the per-task layout (P1b, design 5.2, 5.3, 5.11): two tasks get
// different uids for Bash, custom tools and the file tools; one task cannot read,
// write or list the other's run directory and spill, nor signal its processes, nor
// read the server's keys; the shims refuse ids outside the range; the migration is
// idempotent and survives a crash midway; off after the migration keeps the
// identities; a release kills the uid's processes; revert-layout goes back.
// Run as root, e.g. `unshare -r --map-auto go test -run PerTask ./server/`.

const perTaskTestRange = "24000-24999"

type perTaskFixture struct {
	t                *testing.T
	m                *Manager
	s                *Server
	priv             ExecPrivilege
	data, keyDir     string
	tmp              string // TMPDIR, the walk root of the release sweep
	taskA, taskB     int64  // open tasks: A had a uid recorded before the migration
	taskC            int64  // a closed task
	fileA, spillA    string
	epoch            execid.Epoch
	isoOpts          TaskIsolationOptions
	legacyFileInMain string
}

func newPerTaskFixture(t *testing.T) *perTaskFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	skipWithoutDSN(t)
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	for _, k := range []string{"PATH", envExecBash, envExecUID, envExecGID, envExecHome, envExecLegacy,
		envExecLayout, envExecUIDRange, envExecHomes, envExecTmps} {
		t.Setenv(k, os.Getenv(k))
	}
	tmp, err := os.MkdirTemp("", "artex-pertask-tmp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	if err := os.Chmod(tmp, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	// The release sweeps "every writable mount": here the test's own tree.
	oldWalk := sweepWalk
	sweepWalk = func() (execid.Walk, error) { return execid.Walk{Roots: []string{tmp}}, nil }
	t.Cleanup(func() { sweepWalk = oldWalk })
	// No disposable root unless a test names its own (releaseRoots): the
	// fixture's tree is itself under the real /tmp.
	oldDisposable := sweepDisposable
	sweepDisposable = func() (execid.Disposable, error) { return execid.Disposable{}, nil }
	t.Cleanup(func() { sweepDisposable = oldDisposable })
	data := filepath.Join(tmp, "data")
	keyDir := filepath.Join(tmp, "keys")
	for _, d := range []string{data, keyDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, k := range []string{"jwt.key", "secret.key"} {
		if err := os.WriteFile(filepath.Join(keyDir, k), []byte("key\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	priv, err := ResolveExecPrivilege(DefaultExecUID, DefaultExecGID, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		uninstallTaskLayout()
		agent.SetFileToolIdentity(nil)
	})
	if err := PrepareExecPrivilegeDeferLayout(&priv, data, keyDir, ""); err != nil {
		t.Fatal(err)
	}
	if err := InstallBashShim(priv); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(filepath.SplitList(os.Getenv("PATH"))[0]) })
	m, err := NewManager(data, "")
	if err != nil {
		t.Fatal(err)
	}
	clean := func() {
		_, _ = m.pg.Exec(`DELETE FROM exec_identities`)
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, execid.SettingLayout, execid.SettingLayoutVersion)
	}
	clean()
	// Other tests' tasks of this database would get uids at the migration: close them.
	_, _ = m.pg.Exec(`UPDATE tasks SET status='done', paused=false, queued=false`)
	t.Cleanup(func() {
		clean()
		m.Close()
	})
	f := &perTaskFixture{t: t, m: m, priv: priv, data: data, keyDir: keyDir, tmp: tmp, epoch: "pertask-epoch"}
	f.s = &Server{m: m, execPriv: priv, ctx: context.Background()}
	f.isoOpts = TaskIsolationOptions{Mode: "audit", UIDRange: perTaskTestRange, Priv: priv, Epoch: f.epoch}
	var ids [3]int64
	for i := range ids {
		task, err := m.CreateTask(fmt.Sprintf("per-task %d", i), "isolation", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = mustTaskID(t, task.ID)
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	}
	f.taskA, f.taskB, f.taskC = ids[0], ids[1], ids[2]
	if _, err := m.pg.Exec(`UPDATE tasks SET status='running' WHERE id = ANY($1)`, []int64{f.taskA, f.taskB}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, f.taskC); err != nil {
		t.Fatal(err)
	}

	// Before: the shared layout, with files an agent wrote as 10001.
	if err := applySharedLayout(priv, data); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		main := agent.EnsureRunDir(data, id, 0)
		writeOwned(t, filepath.Join(main, "notes.txt"), DefaultExecUID, DefaultExecGID, 0o664)
		spill := agent.TaskSpillDir(data, strconv.FormatInt(id, 10))
		if err := makeSpillDir(data, spill, DefaultExecGID); err != nil {
			t.Fatal(err)
		}
		writeOwned(t, filepath.Join(spill, "out.txt"), 0, DefaultExecGID, 0o640)
	}
	f.fileA = filepath.Join(data, "tasks", strconv.FormatInt(f.taskA, 10), "main", "notes.txt")
	f.spillA = filepath.Join(agent.TaskSpillDir(data, strconv.FormatInt(f.taskA, 10)), "out.txt")

	// P1a recorded a uid for task A before this build.
	iso, err := ResolveTaskIsolation(context.Background(), m.pg, f.isoOpts)
	if err != nil {
		t.Fatal(err)
	}
	m.SetTaskIsolation(iso)
	if _, _, err := m.EnsureTaskIdentity(context.Background(), db.TargetScopeRef{TaskID: f.taskA}); err != nil {
		t.Fatal(err)
	}
	return f
}

func writeOwned(t *testing.T, path string, uid, gid int, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(path+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

type ownerMode struct {
	uid, gid uint32
	mode     os.FileMode
}

func statOwner(t *testing.T, path string) ownerMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return ownerMode{st.Uid, st.Gid, fi.Mode() & (os.ModePerm | os.ModeSetgid)}
}

func (f *perTaskFixture) start() {
	f.t.Helper()
	iso, err := ResolveTaskIsolation(context.Background(), f.m.pg, f.isoOpts)
	if err != nil {
		f.t.Fatal(err)
	}
	f.m.SetTaskIsolation(iso)
	if err := ApplyTaskLayout(context.Background(), f.m, f.priv, f.data); err != nil {
		f.t.Fatal(err)
	}
}

func (f *perTaskFixture) uid(task int64) uint32 {
	f.t.Helper()
	id, ok := f.m.TaskIdentity(db.TargetScopeRef{TaskID: task})
	if !ok {
		f.t.Fatalf("task %d has no identity", task)
	}
	return id.UID
}

func (f *perTaskFixture) ctx(task int64) context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: task})
}

// bash runs script as the Bash tool of task, with the BashEnv the agent gives it.
func (f *perTaskFixture) bash(task int64, script string) string {
	f.t.Helper()
	id, ok, err := agent.ScopeIdentityFor(agent.ExecScope{TaskID: task})
	if !ok || err != nil {
		f.t.Fatalf("scope identity of task %d: %v %v", task, ok, err)
	}
	in, _ := json.Marshal(map[string]string{"command": script})
	dir := agent.EnsureRunDir(f.data, task, 0)
	res, err := actool.NewBash().Call(context.Background(), in, &actool.ToolContext{WorkingDir: dir, Env: id.Env})
	if err != nil {
		f.t.Fatal(err)
	}
	return res.Flatten()
}

func TestPerTaskMigrationIsIdempotentAndCrashSafeAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	uidA := f.uid(f.taskA)

	// A crash after the first converted scope: the start fails, the layout stays
	// shared, and the next start converges.
	crash := errors.New("simulated crash")
	steps := 0
	layoutApplyStep = func(db.TargetScopeRef) error {
		steps++
		if steps == 1 {
			return crash
		}
		return nil
	}
	iso, err := ResolveTaskIsolation(context.Background(), f.m.pg, f.isoOpts)
	if err != nil {
		t.Fatal(err)
	}
	f.m.SetTaskIsolation(iso)
	if err := ApplyTaskLayout(context.Background(), f.m, f.priv, f.data); !errors.Is(err, crash) {
		t.Fatalf("crashed migration: %v", err)
	}
	layoutApplyStep = nil
	if s, _ := f.m.pg.ExecLayout(); s.Set && s.Layout != string(execid.LayoutShared) {
		t.Fatalf("layout recorded by a crashed migration: %+v", s)
	}
	if f.m.PerTaskLayout() {
		t.Fatal("per-task layout installed by a crashed migration")
	}

	for run := 0; run < 2; run++ {
		f.start()
		if s, _ := f.m.pg.ExecLayout(); s.Layout != string(execid.LayoutPerTask) || s.Version != strconv.Itoa(execid.KnownLayoutVersion) {
			t.Fatalf("run %d: layout %+v", run, s)
		}
		if got := f.uid(f.taskA); got != uidA {
			t.Fatalf("run %d: task A uid %d, want the recorded %d", run, got, uidA)
		}
		uidB := f.uid(f.taskB)
		if uidB == uidA || !iso.Range.Contains(uidB) {
			t.Fatalf("run %d: task B uid %d (A %d)", run, uidB, uidA)
		}
		if _, ok := f.m.TaskIdentity(db.TargetScopeRef{TaskID: f.taskC}); ok {
			t.Fatalf("run %d: the closed task got a uid", run)
		}
		a := strconv.FormatInt(f.taskA, 10)
		c := strconv.FormatInt(f.taskC, 10)
		for path, want := range map[string]ownerMode{
			filepath.Join(f.data, "tasks"):            {0, 0, 0o711},
			filepath.Join(f.data, "sessions"):         {0, 0, 0o711},
			filepath.Join(f.data, "spill", "tasks"):   {0, 0, 0o711},
			filepath.Join(f.data, "tasks", a):         {0, uidA, 0o750},
			filepath.Join(f.data, "tasks", a, "main"): {0, uidA, 0o770 | os.ModeSetgid},
			f.fileA:                           {uidA, uidA, 0o660},
			filepath.Dir(f.spillA):            {0, uidA, 0o750},
			f.spillA:                          {0, uidA, 0o640},
			filepath.Join(f.data, "tasks", c): {0, 0, 0o750},
			filepath.Join(f.data, "tasks", c, "main"):                  {0, 0, 0o770 | os.ModeSetgid},
			filepath.Join(f.data, "tasks", c, "main", "notes.txt"):     {0, 0, 0o660},
			filepath.Join(f.data, execHomesDir, uidName(uidA)):         {uidA, uidA, 0o700},
			filepath.Join(f.data, execTmpDir, uidName(uidA)):           {uidA, uidA, 0o700},
			filepath.Join(f.data, execScriptDir, uidName(uidA)):        {0, uidA, 0o750},
			filepath.Join(f.data, execTmpDir, uidName(DefaultExecUID)): {DefaultExecUID, DefaultExecUID, 0o700},
		} {
			if got := statOwner(t, path); got != want {
				t.Errorf("run %d: %s is %d:%d %v, want %d:%d %v", run, path, got.uid, got.gid, got.mode, want.uid, want.gid, want.mode)
			}
		}
		if os.Getenv(envExecUID) != "" {
			t.Fatalf("run %d: the process-wide executor uid is still set", run)
		}
		uninstallTaskLayout()
	}

	// A closed task that runs again gets a uid and takes its files over.
	f.start()
	if err := f.m.ensureTaskIdentity(context.Background(), strconv.FormatInt(f.taskC, 10)); err != nil {
		t.Fatal(err)
	}
	uidC := f.uid(f.taskC)
	if got := statOwner(t, filepath.Join(f.data, "tasks", strconv.FormatInt(f.taskC, 10), "main", "notes.txt")); got.uid != uidC || got.gid != uidC {
		t.Fatalf("the re-opened task's file is %d:%d, want %d", got.uid, got.gid, uidC)
	}

	// off after the migration: identities kept, only enforcement is off (5.11).
	uninstallTaskLayout()
	f.isoOpts.Mode = "off"
	f.start()
	if !f.m.PerTaskLayout() || f.m.TaskIsolation().Mode != execid.ModeOff {
		t.Fatalf("off after the migration: %s", f.m.TaskIsolation())
	}
	if got := f.uid(f.taskA); got != uidA {
		t.Fatalf("off after the migration: task A uid %d, want %d", got, uidA)
	}
	if out := f.bash(f.taskA, "id -u; cat notes.txt >/dev/null && echo read=ok"); !strings.Contains(out, uidName(uidA)) || !strings.Contains(out, "read=ok") {
		t.Fatalf("off after the migration, task A's Bash:\n%s", out)
	}
}

func sameFile(t *testing.T, a, b string) bool {
	t.Helper()
	fa, err := os.Lstat(a)
	if err != nil {
		t.Fatal(err)
	}
	fb, err := os.Lstat(b)
	if err != nil {
		t.Fatal(err)
	}
	return os.SameFile(fa, fb)
}

// TestPerTaskMigrationBreaksHardLinksAsRoot: a hard link between two tasks, and
// one from a task to a file outside the data directory, made before the migration
// (both names the shared executor's). The migration gives each task name its own
// copy owned by the task's uid, and leaves the outside file as it was. A leftover
// temporary copy from a crash midway is removed by the next pass.
func TestPerTaskMigrationBreaksHardLinksAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	mainB := filepath.Join(f.data, "tasks", strconv.FormatInt(f.taskB, 10), "main")
	fileB := filepath.Join(mainB, "notes.txt")
	linkB := filepath.Join(mainB, "from-a.txt")
	if err := os.Link(f.fileA, linkB); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(filepath.Dir(f.data), "outside.txt")
	writeOwned(t, outside, DefaultExecUID, DefaultExecGID, 0o664)
	linkOut := filepath.Join(filepath.Dir(f.fileA), "outside-link.txt")
	if err := os.Link(outside, linkOut); err != nil {
		t.Fatal(err)
	}
	leftover := filepath.Join(filepath.Dir(f.fileA), relinkTempPrefix+"0011223344556677")
	writeOwned(t, leftover, 0, 0, 0o600)

	f.start()
	uidA, uidB := f.uid(f.taskA), f.uid(f.taskB)
	for _, c := range []struct {
		path string
		uid  uint32
		want string
	}{
		{f.fileA, uidA, f.fileA + "\n"},
		{linkB, uidB, f.fileA + "\n"},
		{fileB, uidB, fileB + "\n"},
		{linkOut, uidA, outside + "\n"},
	} {
		if got := statOwner(t, c.path); got.uid != c.uid || got.gid != c.uid || got.mode != 0o660 {
			t.Errorf("%s is %d:%d %v, want %d:%d 0660", c.path, got.uid, got.gid, got.mode, c.uid, c.uid)
		}
		if b, err := os.ReadFile(c.path); err != nil || string(b) != c.want {
			t.Errorf("%s holds %q (%v), want %q", c.path, b, err, c.want)
		}
	}
	if sameFile(t, f.fileA, linkB) || sameFile(t, outside, linkOut) {
		t.Fatal("a hard link survived the migration")
	}
	if got := statOwner(t, outside); got != (ownerMode{DefaultExecUID, DefaultExecGID, 0o664}) {
		t.Fatalf("the outside file was changed: %+v", got)
	}
	if _, err := os.Lstat(leftover); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the leftover copy is still there: %v", err)
	}
	// Writing through one name no longer reaches the other.
	if out := f.bash(f.taskA, "echo changed > notes.txt && echo ok"); !strings.Contains(out, "ok") {
		t.Fatalf("task A's write: %s", out)
	}
	if b, _ := os.ReadFile(linkB); string(b) != f.fileA+"\n" {
		t.Fatalf("task B's copy changed with A's file: %q", b)
	}
}

// TestPerTaskMigrationRefusesForeignHardLinkAsRoot: a task name hard-linked to a
// root-owned file outside the data directory cannot be re-owned nor copied (an
// agent may not have been able to read it): the migration fails, the layout stays
// shared and the file is untouched. Once the link is gone the migration runs.
func TestPerTaskMigrationRefusesForeignHardLinkAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	secret := filepath.Join(filepath.Dir(f.data), "root-secret.txt")
	writeOwned(t, secret, 0, 0, 0o600)
	link := filepath.Join(filepath.Dir(f.fileA), "secret-link.txt")
	if err := os.Link(secret, link); err != nil {
		t.Fatal(err)
	}
	iso, err := ResolveTaskIsolation(context.Background(), f.m.pg, f.isoOpts)
	if err != nil {
		t.Fatal(err)
	}
	f.m.SetTaskIsolation(iso)
	err = ApplyTaskLayout(context.Background(), f.m, f.priv, f.data)
	if err == nil || !strings.Contains(err.Error(), "hard links") || !strings.Contains(err.Error(), "secret-link.txt") {
		t.Fatalf("migration with a foreign hard link: %v", err)
	}
	if s, _ := f.m.pg.ExecLayout(); s.Set && s.Layout != string(execid.LayoutShared) {
		t.Fatalf("layout recorded despite the refused hard link: %+v", s)
	}
	if f.m.PerTaskLayout() {
		t.Fatal("per-task layout installed despite the refused hard link")
	}
	if got := statOwner(t, secret); got != (ownerMode{0, 0, 0o600}) || !sameFile(t, secret, link) {
		t.Fatalf("the root file was changed: %+v", got)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	f.start()
	if s, _ := f.m.pg.ExecLayout(); s.Layout != string(execid.LayoutPerTask) {
		t.Fatalf("layout after removing the link: %+v", s)
	}
}

func TestPerTaskIdentitiesSeparateTasksAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	f.start()
	uidA, uidB := f.uid(f.taskA), f.uid(f.taskB)
	if uidA == uidB {
		t.Fatalf("both tasks run as %d", uidA)
	}
	b := strconv.FormatInt(f.taskB, 10)
	runB := filepath.Join(f.data, "tasks", b, "main")
	fileB := filepath.Join(runB, "notes.txt")
	spillB := agent.TaskSpillDir(f.data, b)

	// A process of task B, started like B's custom tools.
	name, args, err := execDropCommand(ExecPrivilege{Enabled: true, UID: uidB, GID: uidB}, "sleep", []string{"300"})
	if err != nil {
		t.Fatal(err)
	}
	victim := exec.Command(name, args...)
	victim.Env = agentProcessEnv(f.priv)
	if err := victim.Start(); err != nil {
		t.Fatal(err)
	}
	victimDone := make(chan error, 1)
	go func() { victimDone <- victim.Wait() }()
	defer victim.Process.Kill()
	waitFor(t, func() bool { l, _ := processesOfUID(uidB); return len(l) > 0 })

	// Bash of each task runs as its own uid; A cannot reach B or the keys.
	probe := fmt.Sprintf(`echo "uid=$(id -u) gid=$(id -g) groups=$(id -G) home=$HOME tmp=$TMPDIR umask=$(umask)"
cat '%[1]s' >/dev/null 2>&1 && echo readB=yes || echo readB=no
cat '%[2]s/out.txt' >/dev/null 2>&1 && echo readSpillB=yes || echo readSpillB=no
touch '%[3]s/planted' 2>/dev/null && echo writeB=yes || echo writeB=no
ls '%[2]s' >/dev/null 2>&1 && echo listSpillB=yes || echo listSpillB=no
ls '%[4]s' >/dev/null 2>&1 && echo listTasks=yes || echo listTasks=no
kill -0 %[5]d 2>/dev/null && echo killB=yes || echo killB=no
cat /proc/%[5]d/environ >/dev/null 2>&1 && echo environB=yes || echo environB=no
cat '%[6]s/jwt.key' >/dev/null 2>&1 && echo key=yes || echo key=no
echo own > own.txt && echo writeOwn=yes
`, fileB, spillB, runB, filepath.Join(f.data, "tasks"), victim.Process.Pid, f.keyDir)
	out := f.bash(f.taskA, probe)
	t.Logf("task A probe:\n%s", out)
	for _, want := range []string{
		fmt.Sprintf("uid=%d gid=%d groups=%d", uidA, uidA, uidA),
		"home=" + filepath.Join(f.data, execHomesDir, uidName(uidA)),
		"tmp=" + filepath.Join(f.data, execTmpDir, uidName(uidA)),
		"umask=0007",
		"readB=no", "readSpillB=no", "writeB=no", "listSpillB=no", "listTasks=no",
		"killB=no", "environB=no", "key=no", "writeOwn=yes",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("task A: want %q", want)
		}
	}
	if got := statOwner(t, filepath.Join(f.data, "tasks", strconv.FormatInt(f.taskA, 10), "main", "own.txt")); got.uid != uidA || got.mode&0o007 != 0 {
		t.Errorf("a file task A wrote: %+v", got)
	}
	if out := f.bash(f.taskB, "id -u; cat notes.txt >/dev/null && echo readOwn=yes"); !strings.Contains(out, uidName(uidB)) || !strings.Contains(out, "readOwn=yes") {
		t.Errorf("task B's Bash:\n%s", out)
	}

	// Custom tools: each task's script runs as its uid.
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3: %v", err)
	}
	for _, task := range []int64{f.taskA, f.taskB} {
		priv, err := f.s.execPrivFor(f.ctx(task))
		if err != nil {
			t.Fatal(err)
		}
		code := fmt.Sprintf(`import os
print("uid=%%d" %% os.getuid())
try:
    open(%q).read(); print("readB=yes")
except OSError: print("readB=no")`, fileB)
		got, err := execPython(context.Background(), py, "probe", code, nil, agent.EnsureRunDir(f.data, task, 0), nil, 30*time.Second, priv)
		if err != nil {
			t.Fatal(err)
		}
		wantRead := "readB=no"
		if task == f.taskB {
			wantRead = "readB=yes"
		}
		if !strings.Contains(got, "uid="+uidName(f.uid(task))) || !strings.Contains(got, wantRead) {
			t.Errorf("custom tool of task %d:\n%s", task, got)
		}
		if priv.ScriptDir != filepath.Join(f.data, execScriptDir, uidName(f.uid(task))) {
			t.Errorf("custom tool script dir %s", priv.ScriptDir)
		}
	}
	// A run without a scope gets the untasked executor; a conversation without a
	// uid is refused.
	if p, err := f.s.execPrivFor(context.Background()); err != nil || p.UID != DefaultExecUID {
		t.Errorf("untasked: %+v %v", p, err)
	}
	if _, err := f.s.execPrivFor(agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-999999"})); err == nil {
		t.Error("a conversation without a uid got an identity")
	}

	// File tools: as the run's own uid.
	read := func(task int64, path string) error {
		var openErr error
		if err := agent.RunAsScopeFileIdentity(f.ctx(task), func() { _, openErr = os.ReadFile(path) }); err != nil {
			return err
		}
		return openErr
	}
	if err := read(f.taskA, fileB); !errors.Is(err, os.ErrPermission) {
		t.Errorf("task A's file tools read B's file: %v", err)
	}
	if err := read(f.taskA, f.fileA); err != nil {
		t.Errorf("task A's file tools cannot read its own file: %v", err)
	}
	if err := read(f.taskB, fileB); err != nil {
		t.Errorf("task B's file tools cannot read its own file: %v", err)
	}
	if err := agent.RunAsScopeFileIdentity(context.Background(), func() {}); err == nil {
		t.Error("file tools ran without a scope")
	}

	// Release: deleting B kills its processes and releases its uid for good.
	if _, err := f.m.DeleteTask(b, DeleteTaskOptions{}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-victimDone:
	case <-time.After(10 * time.Second):
		t.Fatal("task B's process survived the release")
	}
	if left, _ := processesOfUID(uidB); len(left) > 0 {
		t.Fatalf("processes of the released uid: %v", left)
	}
	if _, ok := f.m.TaskIdentity(db.TargetScopeRef{TaskID: f.taskB}); ok {
		t.Fatal("the deleted task still has a uid")
	}
	rows, _ := f.m.pg.ExecIdentities(context.Background())
	for _, r := range rows {
		if r.UID == uidB && (r.State != db.ExecIdentityReleased || r.ReleasedEpoch != string(f.epoch)) {
			t.Fatalf("released row: %+v", r)
		}
	}
}

func TestPerTaskShimRefusesForeignIDsAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	f.start()
	run := func(env []string, name string, args ...string) (string, error) {
		c := exec.Command(name, args...)
		c.Env = append(os.Environ(), env...)
		c.Dir = "/"
		out, err := c.CombinedOutput()
		return string(out), err
	}
	for label, uid := range map[string]uint32{"above the range": 25000, "below the range": 23999, "root": 0} {
		name, args, err := execDropCommand(ExecPrivilege{Enabled: true, UID: uid, GID: uid}, "id", []string{"-u"})
		if err != nil {
			t.Fatal(err)
		}
		if out, err := run(nil, name, args...); err == nil || !strings.Contains(out, "refusing executor identity") {
			t.Errorf("drop shim %s (%d): %v\n%s", label, uid, err, out)
		}
	}
	name, args, _ := execDropCommand(ExecPrivilege{Enabled: true, UID: 24500, GID: 24501}, "id", []string{"-u"})
	if out, err := run(nil, name, args...); err == nil || !strings.Contains(out, "gid = uid") {
		t.Errorf("drop shim gid != uid: %v\n%s", err, out)
	}
	// The untasked executor: the drop shim (MCP discovery) yes, Bash no.
	name, args, _ = execDropCommand(f.priv, "id", []string{"-u"})
	if out, err := run(nil, name, args...); err != nil || strings.TrimSpace(out) != uidName(DefaultExecUID) {
		t.Errorf("drop shim untasked: %v\n%s", err, out)
	}
	if out, err := run([]string{envExecUID + "=10001", envExecGID + "=10001"}, "bash", "-c", "id -u"); err == nil || !strings.Contains(out, "outside the per-task range") {
		t.Errorf("bash as the untasked executor: %v\n%s", err, out)
	}
	if out, err := run(nil, "bash", "-c", "id -u"); err == nil || !strings.Contains(out, "identity missing") {
		t.Errorf("bash without a scope identity: %v\n%s", err, out)
	}
	if out, err := run([]string{envExecUID + "=25001", envExecGID + "=25001"}, "bash", "-c", "id -u"); err == nil || !strings.Contains(out, "outside the per-task range") {
		t.Errorf("bash outside the range: %v\n%s", err, out)
	}
	// A task's shell cannot start a shell of another task.
	uidA, uidB := f.uid(f.taskA), f.uid(f.taskB)
	out := f.bash(f.taskA, fmt.Sprintf("ARTEX_EXEC_UID=%d ARTEX_EXEC_GID=%d bash -c 'id -u' 2>&1; echo exit=$?", uidB, uidB))
	if strings.Contains(out, "\n"+uidName(uidB)+"\n") || !strings.Contains(out, "exit=126") {
		t.Errorf("task A (%d) switched to task B (%d):\n%s", uidA, uidB, out)
	}
}

func TestPerTaskSelfTestAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	f.start()
	targets := IsolationTargets{DataDir: f.data, KeyDir: f.keyDir}
	// PrepareExecPrivilege restricted the keys; loosen one behind its back.
	if err := os.Chmod(filepath.Join(f.keyDir, "jwt.key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := TaskIsolationSelfTest(context.Background(), f.m, f.priv, targets); err == nil || !strings.Contains(err.Error(), "jwt.key") {
		t.Fatalf("self-test with world-readable keys: %v", err)
	}
	for _, k := range []string{"jwt.key", "secret.key"} {
		if err := os.Chmod(filepath.Join(f.keyDir, k), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := TaskIsolationSelfTest(context.Background(), f.m, f.priv, targets); err != nil {
		t.Fatalf("self-test: %v", err)
	}
	// The probe uids are left unused: nothing of theirs remains, and the
	// allocator may still hand them out.
	for _, uid := range []uint32{24999, 24998} {
		if left, _ := processesOfUID(uid); len(left) > 0 {
			t.Errorf("probe uid %d left processes %v", uid, left)
		}
	}
	if _, err := os.Lstat(filepath.Join(f.data, isolationProbeDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("probe directory left: %v", err)
	}
}

func TestPerTaskReapKillsOnlyOneUIDAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	start := func(uid uint32, script string) *exec.Cmd {
		c := exec.Command("sh", "-c", script)
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		go c.Wait()
		return c
	}
	// A small fork tree of one uid, and a process of another.
	start(24100, "for i in 1 2 3 4; do (sleep 300 &) ; done; sleep 300")
	other := start(24101, "sleep 300")
	defer other.Process.Kill()
	waitFor(t, func() bool { l, _ := processesOfUID(24100); return len(l) >= 5 })
	if err := reapExecUID(24100); err != nil {
		t.Fatal(err)
	}
	if left, _ := processesOfUID(24100); len(left) > 0 {
		t.Fatalf("left after the reap: %v", left)
	}
	if left, _ := processesOfUID(24101); len(left) != 1 {
		t.Fatalf("the reap touched another uid: %v", left)
	}
	if err := reapExecUID(0); err == nil {
		t.Fatal("reaped uid 0")
	}
}

// TestPerTaskUnverifiedReapKeepsUIDAsRoot: when /proc cannot be read after the
// reap (here: permission denied on a status), the reap is not verified, so the
// release fails and the uid is quarantined, still bound to its task.
func TestPerTaskUnverifiedReapKeepsUIDAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	f.start()
	uidA := f.uid(f.taskA)
	withProc(t, fakeProc{names: []string{"20"}, errs: map[string]error{"20": syscall.EACCES}})
	scope := db.TargetScopeRef{TaskID: f.taskA}
	if err := f.m.releaseScopeIdentity(context.Background(), scope, "test", nil); err == nil || !strings.Contains(err.Error(), "verify the reap") {
		t.Fatalf("release with an unreadable /proc: %v", err)
	}
	if r, ok, err := f.m.pg.ExecIdentityByUID(context.Background(), uidA); err != nil || !ok || r.State != db.ExecIdentityQuarantined || r.TaskID != f.taskA || !strings.Contains(r.Reason, "verify the reap") {
		t.Fatalf("uid after an unverified reap: %+v %v %v, want %d quarantined", r, ok, err, uidA)
	}
}

func TestPerTaskRevertLayoutAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	f.start()
	uidA := f.uid(f.taskA)
	if err := RevertTaskLayout(context.Background(), f.m.pg, execid.ModeAudit, f.priv, f.data); err == nil || !strings.Contains(err.Error(), "off") {
		t.Fatalf("revert with the flag on audit: %v", err)
	}
	if err := RevertTaskLayout(context.Background(), f.m.pg, execid.ModeOff, f.priv, f.data); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("revert with running tasks: %v", err)
	}
	if _, err := f.m.pg.Exec(`UPDATE tasks SET status='done'`); err != nil {
		t.Fatal(err)
	}
	uninstallTaskLayout()
	// A running server holds the instance lock: revert-layout refuses, and
	// runs once the server is gone.
	server, err := f.m.pg.HoldServerLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := RevertTaskLayout(context.Background(), f.m.pg, execid.ModeOff, f.priv, f.data); err == nil || !strings.Contains(err.Error(), "a server is running") {
		t.Fatalf("revert while a server runs: %v", err)
	}
	if s, _ := f.m.pg.ExecLayout(); s.Layout != string(execid.LayoutPerTask) {
		t.Fatalf("layout changed by a refused revert: %+v", s)
	}
	if err := server.Release(); err != nil {
		t.Fatal(err)
	}
	// An unfinished release (draining or quarantined) refuses the revert, which
	// lists the uids and points to the retry; nothing changes.
	stale := uidA + 50
	if _, err := f.m.pg.Exec(`INSERT INTO exec_identities(uid,task_id,state,allocated_epoch,quarantined_at,state_reason) VALUES ($1,987654,'quarantined',$2,now(),'files: 1 inode(s) left')`, int64(stale), string(f.epoch)); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{db.ExecIdentityQuarantined, db.ExecIdentityDraining} {
		if _, err := f.m.pg.Exec(`UPDATE exec_identities SET state=$1, draining_at=now() WHERE uid=$2`, state, int64(stale)); err != nil {
			t.Fatal(err)
		}
		err := RevertTaskLayout(context.Background(), f.m.pg, execid.ModeOff, f.priv, f.data)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("uid %d of task 987654 (%s", stale, state)) || !strings.Contains(err.Error(), "/api/isolation/identities/<uid>/retry") {
			t.Fatalf("revert with a %s uid: %v", state, err)
		}
		if s, _ := f.m.pg.ExecLayout(); s.Layout != string(execid.LayoutPerTask) {
			t.Fatalf("layout changed by a revert refused for a %s uid: %+v", state, s)
		}
		if row := identityRow(t, f.m, uidA); row.State != db.ExecIdentityActive {
			t.Fatalf("uid A changed by a refused revert: %+v", row)
		}
	}
	if _, err := f.m.pg.Exec(`UPDATE exec_identities SET state='released', released_epoch=$2 WHERE uid=$1`, int64(stale), string(f.epoch)); err != nil {
		t.Fatal(err)
	}
	if err := RevertTaskLayout(context.Background(), f.m.pg, execid.ModeOff, f.priv, f.data); err != nil {
		t.Fatal(err)
	}
	if s, _ := f.m.pg.ExecLayout(); s.Layout != string(execid.LayoutShared) {
		t.Fatalf("layout after revert: %+v", s)
	}
	a := strconv.FormatInt(f.taskA, 10)
	for path, want := range map[string]ownerMode{
		filepath.Join(f.data, "tasks"):            {0, 0, 0o755},
		filepath.Join(f.data, "tasks", a):         {0, 0, 0o755},
		filepath.Join(f.data, "tasks", a, "main"): {0, DefaultExecGID, 0o775 | os.ModeSetgid},
		f.fileA:                              {DefaultExecUID, DefaultExecGID, 0o660},
		filepath.Dir(f.spillA):               {0, DefaultExecGID, 0o750},
		filepath.Join(f.data, execScriptDir): {0, DefaultExecGID, 0o750},
	} {
		if got := statOwner(t, path); got != want {
			t.Errorf("%s is %d:%d %v, want %d:%d %v", path, got.uid, got.gid, got.mode, want.uid, want.gid, want.mode)
		}
	}
	for _, dir := range []string{execHomesDir, execTmpDir} {
		if _, err := os.Lstat(filepath.Join(f.data, dir)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left after revert: %v", dir, err)
		}
	}
	rows, _ := f.m.pg.ExecIdentities(context.Background())
	for _, r := range rows {
		if r.State == db.ExecIdentityActive {
			t.Errorf("active identity after revert: %+v", r)
		}
	}
	// The revert keeps the no-reuse rule: uid A is released, never handed out again.
	found := false
	for _, r := range rows {
		found = found || r.UID == uidA
	}
	if !found {
		t.Error("revert deleted the identity rows")
	}
	// Shared + off afterwards behaves as before the migration.
	f.isoOpts.Mode = "off"
	f.start()
	if f.m.PerTaskLayout() || f.m.TaskIdentitiesEnabled() {
		t.Fatalf("after revert: %s", f.m.TaskIsolation())
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
