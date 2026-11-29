package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
)

// runAs runs a shell script as uid:uid and returns its output.
func runAs(t *testing.T, uid uint32, script string) string {
	t.Helper()
	c := exec.Command("sh", "-c", script)
	c.Dir = "/"
	c.Env = []string{"PATH=/usr/bin:/bin"}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("as uid %d: %s: %v\n%s", uid, script, err, out)
	}
	return string(out)
}

// releaseRoots are the "writable mounts" of a release test: the fixture's tree,
// a real directory of /dev/shm, and /dev/mqueue when it is mounted. The
// disposable roots are /tmp and /var/tmp stand-ins inside the fixture's tree,
// the /dev/shm directory and /dev/mqueue; the rest of the tree (data, keys,
// skills) is scan-only.
type releaseRoots struct {
	sysTmp, varTmp, shm string
	mqueue              bool
	// mounts is the synthetic mount table the deletion policy sees: "/" holds
	// every fixture root; a test adds nested mounts (addMount) to model a
	// volume mounted under a disposable root.
	mounts *[]execid.Mount
}

// addMount declares dir as a separate writable mount in the policy's table.
func (r releaseRoots) addMount(dir, fstype string) {
	*r.mounts = append(*r.mounts, execid.Mount{Point: dir, FSType: fstype})
}

func (f *perTaskFixture) releaseRoots() releaseRoots {
	t := f.t
	t.Helper()
	r := releaseRoots{sysTmp: filepath.Join(f.tmp, "tmp"), varTmp: filepath.Join(f.tmp, "var-tmp")}
	for _, d := range []string{r.sysTmp, r.varTmp} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o777|os.ModeSticky); err != nil {
			t.Fatal(err)
		}
	}
	shm, err := os.MkdirTemp("/dev/shm", "artex-release-")
	if err != nil {
		t.Skipf("no /dev/shm: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(shm) })
	if err := os.Chmod(shm, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	r.shm = shm
	roots := []string{f.tmp, shm}
	disposable := []string{r.sysTmp, r.varTmp, shm}
	if mq, err := execid.MqueueMounts(); err == nil && len(mq) > 0 {
		r.mqueue = true
		roots = append(roots, mq[0])
		disposable = append(disposable, mq[0])
	}
	old := sweepWalk
	sweepWalk = func() (execid.Walk, error) { return execid.Walk{Roots: roots}, nil }
	t.Cleanup(func() { sweepWalk = old })
	mounts := []execid.Mount{{Point: "/", FSType: "overlay"}}
	r.mounts = &mounts
	oldDisposable := sweepDisposable
	sweepDisposable = func() (execid.Disposable, error) { return execid.NewDisposableAt(disposable, *r.mounts), nil }
	t.Cleanup(func() { sweepDisposable = oldDisposable })
	return r
}

// plant leaves, as uid, one entry of each class: files in /tmp, /var/tmp and
// /dev/shm (and a directory tree with a symlink), SysV shm, sem and msg objects,
// a POSIX message queue when mqueue is mounted, a file in its run directory and
// its home and temp directories, and a background process.
func (f *perTaskFixture) plant(r releaseRoots, task int64, uid uint32) (files []string, ipcIDs []string) {
	t := f.t
	t.Helper()
	tag := strconv.FormatUint(uint64(uid), 10)
	files = []string{
		filepath.Join(r.sysTmp, "f-"+tag),
		filepath.Join(r.varTmp, "f-"+tag),
		filepath.Join(r.shm, "f-"+tag),
		filepath.Join(r.sysTmp, "d-"+tag),
	}
	runAs(t, uid, fmt.Sprintf(`set -e
echo x > %[1]s; echo x > %[2]s; echo x > %[3]s
mkdir -p %[4]s/a/b; echo x > %[4]s/a/b/f; ln -s /etc/passwd %[4]s/link; chmod 500 %[4]s/a`, files[0], files[1], files[2], files[3]))
	out := runAs(t, uid, "ipcmk -M 4096; ipcmk -S 1; ipcmk -Q")
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fields := strings.Fields(line)
		ipcIDs = append(ipcIDs, fields[len(fields)-1])
	}
	if len(ipcIDs) != 3 {
		t.Fatalf("ipcmk: %q", out)
	}
	if r.mqueue {
		runAs(t, uid, fmt.Sprintf(`python3 -c 'import ctypes,os,sys; rt=ctypes.CDLL("librt.so.1",use_errno=True); sys.exit(0 if rt.mq_open(b"/artex-q-%s", os.O_CREAT|os.O_RDWR, 0o600, None) >= 0 else 1)'`, tag))
		files = append(files, "/dev/mqueue/artex-q-"+tag)
	}
	id := execid.IdentityFor(uid)
	if _, err := f.m.identities.layout.scopePriv(f.priv, id); err != nil {
		t.Fatal(err)
	}
	runAs(t, uid, fmt.Sprintf("echo x > %s/cache; echo x > %s/tmpfile", f.m.identities.layout.path(execHomesDir, tag), f.m.identities.layout.path(execTmpDir, tag)))
	writeOwned(t, filepath.Join(f.data, "tasks", strconv.FormatInt(task, 10), "main", "out-"+tag), int(uid), int(uid), 0o660)
	c := exec.Command("sh", "-c", "sleep 300 & sleep 300")
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}, Setsid: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	go c.Wait()
	waitFor(t, func() bool { l, _ := processesOfUID(uid); return len(l) >= 2 })
	return files, ipcIDs
}

func ipcIDsOf(t *testing.T, uid uint32) []execid.IPCObject {
	t.Helper()
	objs, err := execid.SysVIPCObjects()
	if err != nil {
		t.Fatal(err)
	}
	var out []execid.IPCObject
	for _, o := range objs {
		if o.Matches(uid) {
			out = append(out, o)
		}
	}
	return out
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

// TestReleaseCleansEveryClassAsRoot: the release of task A removes A's processes,
// SysV objects, POSIX queue and files in /tmp, /var/tmp and /dev/shm, removes its
// home and temp directories, makes its run directory root-only, and marks the uid
// released; task B's objects of every class stay. A restore of A then gets a
// fresh uid that takes over A's files.
func TestReleaseCleansEveryClassAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	f.start()
	r := f.releaseRoots()
	ctx := context.Background()
	uidA, uidB := f.uid(f.taskA), f.uid(f.taskB)
	filesA, _ := f.plant(r, f.taskA, uidA)
	filesB, _ := f.plant(r, f.taskB, uidB)
	t.Cleanup(func() {
		_ = reapExecUID(uidB)
		for _, o := range ipcIDsOf(t, uidB) {
			_ = execid.RemoveSysVIPC(o)
		}
		for _, p := range filesB {
			_ = os.RemoveAll(p)
		}
	})
	if n := len(ipcIDsOf(t, uidA)); n != 3 {
		t.Fatalf("SysV objects of A before: %d", n)
	}
	scopeA := db.TargetScopeRef{TaskID: f.taskA}
	if err := f.m.releaseScopeIdentity(ctx, scopeA, "task archived", nil); err != nil {
		t.Fatalf("release: %v", err)
	}
	if row := identityRow(t, f.m, uidA); row.State != db.ExecIdentityReleased {
		t.Fatalf("row of A: %+v", row)
	}
	if left, _ := processesOfUID(uidA); len(left) > 0 {
		t.Fatalf("processes of A left: %v", left)
	}
	if objs := ipcIDsOf(t, uidA); len(objs) > 0 {
		t.Fatalf("SysV objects of A left: %v", objs)
	}
	for _, p := range filesA {
		if exists(p) {
			t.Errorf("%s of A left", p)
		}
	}
	if !exists("/etc/passwd") {
		t.Fatal("the symlink target was removed")
	}
	tag := strconv.FormatUint(uint64(uidA), 10)
	for _, d := range []string{execHomesDir, execTmpDir, execScriptDir} {
		if exists(filepath.Join(f.data, d, tag)) {
			t.Errorf("%s/%s of A left", d, tag)
		}
	}
	runFile := filepath.Join(f.data, "tasks", strconv.FormatInt(f.taskA, 10), "main", "out-"+tag)
	if got := statOwner(t, runFile); got.uid != 0 || got.gid != 0 {
		t.Fatalf("A's run file after the release: %+v", got)
	}
	// Nothing of A is left anywhere in the walk.
	w, _ := sweepWalk()
	if owned, err := execid.FindOwned(ctx, w, map[uint32]bool{uidA: true}); err != nil || len(owned) > 0 {
		t.Fatalf("inodes of A after the release: %+v %v", owned, err)
	}
	// B is untouched, every class.
	for _, p := range filesB {
		if !exists(p) {
			t.Errorf("%s of B removed", p)
		}
	}
	if n := len(ipcIDsOf(t, uidB)); n != 3 {
		t.Errorf("SysV objects of B: %d", n)
	}
	if left, _ := processesOfUID(uidB); len(left) < 2 {
		t.Errorf("processes of B: %v", left)
	}

	// The restore: a fresh uid takes A's files over; the released one is never
	// handed out again.
	if err := f.m.adoptScopeFiles(ctx, scopeA); err != nil {
		t.Fatal(err)
	}
	fresh := f.uid(f.taskA)
	if fresh == uidA || fresh == uidB {
		t.Fatalf("restore got uid %d (A %d, B %d)", fresh, uidA, uidB)
	}
	if got := statOwner(t, runFile); got.uid != fresh || got.gid != fresh {
		t.Fatalf("A's run file after the restore: %+v, want %d", got, fresh)
	}
}

// TestReleaseFailuresQuarantineAsRoot: a SysV object the uid cannot remove (it
// only carries its gid) and an inode of the uid in the data directory outside
// its scope each leave the uid quarantined with the reason; restore and browser
// start are refused; once the cause is gone the start-up retry releases it.
func TestReleaseFailuresQuarantineAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	f.start()
	r := f.releaseRoots()
	_ = r
	ctx := context.Background()
	uidA := f.uid(f.taskA)
	scopeA := db.TargetScopeRef{TaskID: f.taskA}

	// A segment of root's that carries A's gid: the IPC shim (as A) cannot
	// remove it, the check finds it.
	shm, err := unix.SysvShmGet(unix.IPC_PRIVATE, 4096, unix.IPC_CREAT|0o600)
	if err != nil {
		t.Skipf("no SysV shm: %v", err)
	}
	defer unix.SysvShmCtl(shm, unix.IPC_RMID, nil)
	var desc unix.SysvShmDesc
	if _, err := unix.SysvShmCtl(shm, unix.IPC_STAT, &desc); err != nil {
		t.Fatal(err)
	}
	desc.Perm.Gid = uidA
	if _, err := unix.SysvShmCtl(shm, unix.IPC_SET, &desc); err != nil {
		t.Fatal(err)
	}
	if err := f.m.releaseScopeIdentity(ctx, scopeA, "task deleted", nil); err == nil {
		t.Fatal("release with a foreign segment of A's gid")
	}
	row := identityRow(t, f.m, uidA)
	if row.State != db.ExecIdentityQuarantined || !strings.HasPrefix(row.Reason, "ipc: SysV IPC object(s) of uid") || !strings.Contains(row.Reason, "shm id "+strconv.Itoa(shm)) {
		t.Fatalf("row after the IPC failure: %+v", row)
	}
	// Refused: admission, archive restore (adoptScopeFiles), browser start
	// (execPrivForScope with allocate).
	if err := f.m.ensureTaskIdentity(ctx, strconv.FormatInt(f.taskA, 10)); !errors.Is(err, db.ErrExecIdentityQuarantined) {
		t.Fatalf("admission: %v", err)
	}
	if err := f.m.adoptScopeFiles(ctx, scopeA); !errors.Is(err, db.ErrExecIdentityQuarantined) {
		t.Fatalf("restore: %v", err)
	}
	if _, err := f.m.execPrivForScope(f.priv, agent.ExecScope{TaskID: f.taskA}, true); !errors.Is(err, db.ErrExecIdentityQuarantined) {
		t.Fatalf("browser start: %v", err)
	}
	if _, err := unix.SysvShmCtl(shm, unix.IPC_RMID, nil); err != nil {
		t.Fatal(err)
	}

	// An inode of A in the data directory outside its scope directories.
	stray := filepath.Join(f.data, "stray-"+strconv.FormatUint(uint64(uidA), 10))
	writeOwned(t, stray, int(uidA), int(uidA), 0o600)
	f.m.RunIdentityMaintenance(ctx)
	row = identityRow(t, f.m, uidA)
	if row.State != db.ExecIdentityQuarantined || !strings.HasPrefix(row.Reason, "files: 1 inode(s) of uid") || !strings.Contains(row.Reason, stray) || row.ReleaseAttempts != 2 {
		t.Fatalf("row after the data-directory failure: %+v", row)
	}
	if !exists(stray) {
		t.Fatal("a file of the data directory was removed")
	}
	if err := os.Remove(stray); err != nil {
		t.Fatal(err)
	}
	f.m.RunIdentityMaintenance(ctx)
	if row := identityRow(t, f.m, uidA); row.State != db.ExecIdentityReleased {
		t.Fatalf("row after the start-up retry: %+v", row)
	}
	if err := f.m.adoptScopeFiles(ctx, scopeA); err != nil {
		t.Fatalf("restore after the release: %v", err)
	}
	if f.uid(f.taskA) == uidA {
		t.Fatal("restore got the released uid")
	}
}

// TestMountSweeperAsRoot: in a new epoch a released uid with nothing left
// becomes free; one with an inode left in a writable mount, or a SysV object,
// stays released.
func TestMountSweeperAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	f.start()
	r := f.releaseRoots()
	ctx := context.Background()
	uidA, uidB := f.uid(f.taskA), f.uid(f.taskB)
	for _, s := range []db.TargetScopeRef{{TaskID: f.taskA}, {TaskID: f.taskB}} {
		if err := f.m.releaseScopeIdentity(ctx, s, "task deleted", nil); err != nil {
			t.Fatal(err)
		}
	}
	// A third released uid, C, keeps a SysV object (owner set to C).
	uidC := uidB + 1
	if _, err := f.m.pg.Exec(`INSERT INTO exec_identities(uid,task_id,state,allocated_epoch,released_epoch) VALUES ($1,987654,'released',$2,$2)`, int64(uidC), string(f.epoch)); err != nil {
		t.Fatal(err)
	}
	shm, err := unix.SysvShmGet(unix.IPC_PRIVATE, 4096, unix.IPC_CREAT|0o600)
	if err != nil {
		t.Skipf("no SysV shm: %v", err)
	}
	defer unix.SysvShmCtl(shm, unix.IPC_RMID, nil)
	var desc unix.SysvShmDesc
	if _, err := unix.SysvShmCtl(shm, unix.IPC_STAT, &desc); err != nil {
		t.Fatal(err)
	}
	desc.Perm.Uid = uidC
	if _, err := unix.SysvShmCtl(shm, unix.IPC_SET, &desc); err != nil {
		t.Fatal(err)
	}
	// B left a file in /var/tmp after its release (the container was restarted,
	// not recreated: the writable layer kept it).
	leftover := filepath.Join(r.varTmp, "kept-by-b")
	writeOwned(t, leftover, 0, int(uidB), 0o640)

	// Same epoch: nothing is a candidate.
	f.m.RunIdentityMaintenance(ctx)
	for _, uid := range []uint32{uidA, uidB, uidC} {
		if row := identityRow(t, f.m, uid); row.State != db.ExecIdentityReleased {
			t.Fatalf("uid %d swept in its own epoch: %+v", uid, row)
		}
	}
	// New epoch.
	f.isoOpts.Epoch = "pertask-epoch-2"
	f.start()
	f.m.RunIdentityMaintenance(ctx)
	want := map[uint32]string{uidA: db.ExecIdentityFree, uidB: db.ExecIdentityReleased, uidC: db.ExecIdentityReleased}
	for uid, state := range want {
		if row := identityRow(t, f.m, uid); row.State != state {
			t.Errorf("uid %d after the sweep: %+v, want %s", uid, row, state)
		}
	}
	// Once the leftover is gone, the next new epoch frees B too.
	if err := os.Remove(leftover); err != nil {
		t.Fatal(err)
	}
	f.isoOpts.Epoch = "pertask-epoch-3"
	f.start()
	f.m.RunIdentityMaintenance(ctx)
	if row := identityRow(t, f.m, uidB); row.State != db.ExecIdentityFree {
		t.Fatalf("uid B after its leftover went: %+v", row)
	}
	// A walk error proves nothing.
	if _, err := (mountSweeper{}).Sweep(ctx, []uint32{uidC}); err != nil {
		t.Fatal(err)
	}
	old := sweepWalk
	sweepWalk = func() (execid.Walk, error) { return execid.Walk{}, errors.New("no mountinfo") }
	defer func() { sweepWalk = old }()
	if clean, err := (mountSweeper{}).Sweep(ctx, []uint32{uidC}); err == nil || clean[uidC] {
		t.Fatalf("sweep with a walk error: %v %v", clean, err)
	}
}

// TestReleaseKeepsForeignEntriesAsRoot: a directory of A in /tmp holding a file
// of B and one of root loses A's own file only; the directory, left non-empty,
// quarantines the uid with its path. Once the foreign entries are gone the
// start-up retry removes it and releases the uid.
func TestReleaseKeepsForeignEntriesAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	f.start()
	r := f.releaseRoots()
	ctx := context.Background()
	uidA, uidB := f.uid(f.taskA), f.uid(f.taskB)
	dir := filepath.Join(r.sysTmp, "a-dir")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, int(uidA), int(uidA)); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(dir, "own")
	foreign := []string{filepath.Join(dir, "of-b"), filepath.Join(dir, "of-root")}
	writeOwned(t, own, int(uidA), int(uidA), 0o600)
	writeOwned(t, foreign[0], int(uidB), int(uidB), 0o600)
	writeOwned(t, foreign[1], 0, 0, 0o600)

	scopeA := db.TargetScopeRef{TaskID: f.taskA}
	if err := f.m.releaseScopeIdentity(ctx, scopeA, "task deleted", nil); err == nil {
		t.Fatal("release with foreign entries in a directory of A")
	}
	row := identityRow(t, f.m, uidA)
	if row.State != db.ExecIdentityQuarantined || !strings.HasPrefix(row.Reason, "files: ") || !strings.Contains(row.Reason, dir+" (not removed: it holds entries of another owner)") {
		t.Fatalf("row: %+v", row)
	}
	if exists(own) {
		t.Error("A's own file in its directory was kept")
	}
	for _, p := range foreign {
		if !exists(p) {
			t.Errorf("foreign %s removed", p)
		}
	}
	for _, p := range foreign {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	f.m.RunIdentityMaintenance(ctx)
	if row := identityRow(t, f.m, uidA); row.State != db.ExecIdentityReleased {
		t.Fatalf("row after the retry: %+v", row)
	}
	if exists(dir) {
		t.Fatal("A's emptied directory was kept")
	}
}

// TestReleaseScanOnlyMountsAsRoot: an inode of A in skills, in the keys
// directory or in an operator volume (all outside the disposable roots)
// quarantines the release with its path and is left as it was, neither removed
// nor chowned; A's files in the disposable roots are removed all the same. Once
// the operator has dealt with them the retry releases the uid.
func TestReleaseScanOnlyMountsAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	f.start()
	r := f.releaseRoots()
	ctx := context.Background()
	uidA := f.uid(f.taskA)
	tag := strconv.FormatUint(uint64(uidA), 10)
	volume := filepath.Join(f.tmp, "operator-volume")
	skills := filepath.Join(f.tmp, "skills")
	for _, d := range []string{volume, skills} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	scanOnly := []string{filepath.Join(skills, "unapproved-"+tag), filepath.Join(f.keyDir, "planted-"+tag), filepath.Join(volume, "f-"+tag)}
	for _, p := range scanOnly {
		writeOwned(t, p, int(uidA), int(uidA), 0o640)
	}
	disposable := []string{filepath.Join(r.sysTmp, "f-"+tag), filepath.Join(r.varTmp, "f-"+tag), filepath.Join(r.shm, "f-"+tag)}
	for _, p := range disposable {
		writeOwned(t, p, int(uidA), int(uidA), 0o600)
	}

	scopeA := db.TargetScopeRef{TaskID: f.taskA}
	if err := f.m.releaseScopeIdentity(ctx, scopeA, "task deleted", nil); err == nil {
		t.Fatal("release with inodes of A in scan-only mounts")
	}
	row := identityRow(t, f.m, uidA)
	if row.State != db.ExecIdentityQuarantined || !strings.HasPrefix(row.Reason, "files: 3 inode(s) of uid") {
		t.Fatalf("row: %+v", row)
	}
	for _, p := range scanOnly {
		if !strings.Contains(row.Reason, p+" (scan-only") {
			t.Errorf("reason does not name %s: %s", p, row.Reason)
		}
		if got := statOwner(t, p); got.uid != uidA || got.gid != uidA || got.mode != 0o640 {
			t.Errorf("%s was changed: %+v", p, got)
		}
	}
	for _, p := range disposable {
		if exists(p) {
			t.Errorf("%s of A in a disposable root left", p)
		}
	}
	// The operator reviews and removes them; the retry releases the uid.
	for _, p := range scanOnly {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	writeOwned(t, disposable[0], int(uidA), int(uidA), 0o600)
	f.m.RunIdentityMaintenance(ctx)
	if row := identityRow(t, f.m, uidA); row.State != db.ExecIdentityReleased {
		t.Fatalf("row after the retry: %+v", row)
	}
	if exists(disposable[0]) {
		t.Fatal("A's file in /tmp survived the retry")
	}
}

// A volume mounted under a disposable root is scan-only: the uid's files in it
// quarantine the release and stay untouched, while its files directly in /tmp
// and /dev/shm are removed (review of #17: deciding by path prefix alone
// deleted /tmp/workspace/task-owned).
func TestReleaseNestedVolumeUnderDisposableRootAsRoot(t *testing.T) {
	f := newPerTaskFixture(t)
	f.start()
	r := f.releaseRoots()
	ctx := context.Background()
	uidA := f.uid(f.taskA)
	tag := strconv.FormatUint(uint64(uidA), 10)
	nested := []string{filepath.Join(r.sysTmp, "workspace"), filepath.Join(r.shm, "vol")}
	for _, d := range nested {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		r.addMount(d, "ext4")
	}
	inVolume := []string{filepath.Join(nested[0], "task-owned-"+tag), filepath.Join(nested[1], "task-owned-"+tag)}
	for _, p := range inVolume {
		writeOwned(t, p, int(uidA), int(uidA), 0o640)
	}
	scratch := []string{filepath.Join(r.sysTmp, "scratch-"+tag), filepath.Join(r.shm, "seg-"+tag)}
	for _, p := range scratch {
		writeOwned(t, p, int(uidA), int(uidA), 0o600)
	}

	scopeA := db.TargetScopeRef{TaskID: f.taskA}
	if err := f.m.releaseScopeIdentity(ctx, scopeA, "task deleted", nil); err == nil {
		t.Fatal("release with inodes of A in volumes nested under /tmp and /dev/shm")
	}
	row := identityRow(t, f.m, uidA)
	if row.State != db.ExecIdentityQuarantined {
		t.Fatalf("row: %+v", row)
	}
	for _, p := range inVolume {
		if !strings.Contains(row.Reason, p) {
			t.Errorf("reason does not name %s: %s", p, row.Reason)
		}
		if !exists(p) {
			t.Fatalf("%s in a nested volume was deleted", p)
		}
		if got := statOwner(t, p); got.uid != uidA || got.gid != uidA || got.mode != 0o640 {
			t.Errorf("%s was changed: %+v", p, got)
		}
	}
	for _, p := range scratch {
		if exists(p) {
			t.Errorf("%s of A directly in a disposable root left", p)
		}
	}
	// The operator removes them; the retry releases the uid.
	for _, p := range inVolume {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	f.m.RunIdentityMaintenance(ctx)
	if row := identityRow(t, f.m, uidA); row.State != db.ExecIdentityReleased {
		t.Fatalf("row after the retry: %+v", row)
	}
}
