//go:build linux

package execid

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMountWalkOfThisProcess(t *testing.T) {
	w, err := MountWalk()
	if err != nil {
		t.Fatal(err)
	}
	if !w.Skip["/proc"] {
		t.Fatalf("/proc not skipped: %v", w.Roots)
	}
	for _, r := range w.Roots {
		if r == "/proc" || r == "/sys" {
			t.Fatalf("pseudo filesystem %s is a root", r)
		}
	}
}

// TestRemoveOwnedTree runs as any user: every inode the test creates is its own,
// so "owned by id" is every inode under the tree; what keep protects stays, and a
// symlink is removed, never followed.
func TestRemoveOwnedTree(t *testing.T) {
	base := t.TempDir()
	tree := filepath.Join(base, "tree")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{filepath.Join(tree, "a", "b"), filepath.Join(tree, "kept", "k"), outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(tree, "a", "b", "f"), filepath.Join(tree, "top"), filepath.Join(tree, "kept", "k", "f"), filepath.Join(outside, "victim")} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(tree, "link")); err != nil {
		t.Fatal(err)
	}
	me := uint32(os.Getuid())
	w := Walk{Roots: []string{tree}}

	found, err := FindOwned(t.Context(), w, map[uint32]bool{me: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 9 { // tree, a, b, f, top, kept, k, f, link
		t.Fatalf("found %d: %+v", len(found), found)
	}
	if other, err := FindOwned(t.Context(), w, map[uint32]bool{me + 1: true}); err != nil || len(other) != 0 && os.Getuid() != 0 {
		t.Fatalf("found for another uid: %+v %v", other, err)
	}

	disposable := func(p string) bool { return !strings.HasPrefix(p, filepath.Join(tree, "kept")) }
	removed, left, err := RemoveOwned(t.Context(), w, me, disposable)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range removed {
		names = append(names, strings.TrimPrefix(r.Path, tree+"/"))
	}
	sort.Strings(names)
	if strings.Join(names, " ") != "a a/b a/b/f link top" {
		t.Fatalf("removed %v", names)
	}
	// The walk root (a mount point in production) and the scan-only tree are
	// reported.
	if len(left) != 4 {
		t.Fatalf("left: %+v", left)
	}
	for _, o := range left[1:] {
		if !errors.Is(o.Err, ErrScanOnly) {
			t.Fatalf("scan-only %s: %v", o.Path, o.Err)
		}
	}
	// No disposable root at all: everything is scan-only.
	if removed, left, err := RemoveOwned(t.Context(), w, me, nil); err != nil || len(removed) != 0 || len(left) != 4 {
		t.Fatalf("without a disposable root: %+v %+v %v", removed, left, err)
	}
	if _, err := os.Stat(filepath.Join(outside, "victim")); err != nil {
		t.Fatalf("the symlink target was touched: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tree, "kept", "k", "f")); err != nil {
		t.Fatalf("kept file removed: %v", err)
	}
	// Skip: a path never entered.
	w.Skip = map[string]bool{filepath.Join(tree, "kept"): true}
	if found, err := FindOwned(t.Context(), w, map[uint32]bool{me: true}); err != nil || len(found) != 1 {
		t.Fatalf("with kept skipped: %+v %v", found, err)
	}
	// A tree that cannot be read fails the search (fail closed), unless root.
	if os.Getuid() != 0 {
		locked := filepath.Join(tree, "locked")
		if err := os.Mkdir(locked, 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(locked, 0o755)
		if _, err := FindOwned(t.Context(), Walk{Roots: []string{tree}}, map[uint32]bool{me: true}); err == nil {
			t.Fatal("unreadable directory passed the search")
		}
	}
}

// TestRemoveOwnedMixedOwnersAsRoot: a directory tree of uid A holding entries
// of B and of root (a file, a directory of B with a file of A inside, a hard
// link to a foreign inode, a symlink pointing elsewhere) loses A's inodes only.
// The directories of A left non-empty by foreign entries stay and are reported.
func TestRemoveOwnedMixedOwnersAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const a, b = 61001, 61002
	base := t.TempDir()
	tree := filepath.Join(base, "tree")
	outside := filepath.Join(base, "outside")
	p := func(parts ...string) string { return filepath.Join(append([]string{tree}, parts...)...) }
	mk := func(path string, uid, gid int, dir bool) {
		t.Helper()
		var err error
		if dir {
			err = os.Mkdir(path, 0o755)
		} else {
			err = os.WriteFile(path, []byte("x"), 0o644)
		}
		if err == nil {
			err = os.Lchown(path, uid, gid)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	mk(tree, 0, 0, true)
	mk(outside, 0, 0, true)
	mk(filepath.Join(outside, "victim"), 0, 0, false)
	mk(filepath.Join(outside, "foreign"), b, b, false)
	mk(p("adir"), a, a, true)
	mk(p("adir", "bfile"), b, b, false)
	mk(p("adir", "rootfile"), 0, 0, false)
	mk(p("adir", "afile"), a, a, false)
	mk(p("adir", "agid"), 0, a, false) // the uid's gid on root's file: the uid's
	mk(p("adir", "asub"), a, a, true)
	mk(p("adir", "asub", "bdir"), b, b, true)
	mk(p("adir", "asub", "bdir", "afile"), a, a, false)
	mk(p("adir", "asub", "bdir", "bfile"), b, b, false)
	if err := os.Symlink(filepath.Join(outside, "victim"), p("adir", "asub", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(p("adir", "asub", "link"), a, a); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(outside, "foreign"), p("adir", "hardlink")); err != nil {
		t.Fatal(err)
	}
	mk(p("aonly"), a, a, true)
	mk(p("aonly", "sub"), a, a, true)
	mk(p("aonly", "sub", "f"), a, a, false)
	mk(p("bdir"), b, b, true)
	mk(p("bdir", "afile"), a, a, false)
	if err := os.Chmod(p("adir", "asub"), 0o500); err != nil {
		t.Fatal(err)
	}

	all := func(string) bool { return true }
	removed, left, err := RemoveOwned(t.Context(), Walk{Roots: []string{tree}}, a, all)
	if err != nil {
		t.Fatal(err)
	}
	rel := func(list []Owned) string {
		var names []string
		for _, o := range list {
			names = append(names, strings.TrimPrefix(o.Path, tree+"/"))
		}
		sort.Strings(names)
		return strings.Join(names, " ")
	}
	if got, want := rel(removed), "adir/afile adir/agid adir/asub/bdir/afile adir/asub/link aonly aonly/sub aonly/sub/f bdir/afile"; got != want {
		t.Fatalf("removed %q, want %q", got, want)
	}
	if got, want := rel(left), "adir adir/asub"; got != want {
		t.Fatalf("left %q, want %q", got, want)
	}
	for _, o := range left {
		if o.Err == nil || !strings.Contains(o.Err.Error(), "another owner") {
			t.Fatalf("left %s without the reason: %v", o.Path, o.Err)
		}
	}
	for _, keep := range []string{p("adir", "bfile"), p("adir", "rootfile"), p("adir", "hardlink"),
		p("adir", "asub", "bdir", "bfile"), p("bdir"), filepath.Join(outside, "victim"), filepath.Join(outside, "foreign")} {
		if _, err := os.Lstat(keep); err != nil {
			t.Errorf("foreign %s removed: %v", keep, err)
		}
	}
	var st unix.Stat_t
	if err := unix.Stat(filepath.Join(outside, "foreign"), &st); err != nil || st.Nlink != 2 {
		t.Fatalf("the foreign inode lost its link: %+v %v", st, err)
	}
	// Nothing of A is left but the two directories that hold foreign entries.
	found, err := FindOwned(t.Context(), Walk{Roots: []string{tree}}, map[uint32]bool{a: true})
	if err != nil || rel(found) != "adir adir/asub" {
		t.Fatalf("inodes of A after: %q %v", rel(found), err)
	}
}

// TestSysVIPCListAndRemove creates one object of each kind as the test user,
// finds it in /proc/sysvipc and removes it.
func TestSysVIPCListAndRemove(t *testing.T) {
	shm, err := unix.SysvShmGet(unix.IPC_PRIVATE, 4096, unix.IPC_CREAT|0o600)
	if err != nil {
		t.Skipf("no SysV shared memory: %v", err)
	}
	sem, _, e := unix.Syscall(unix.SYS_SEMGET, uintptr(unix.IPC_PRIVATE), 1, uintptr(unix.IPC_CREAT|0o600))
	if e != 0 {
		t.Fatalf("semget: %v", e)
	}
	msg, _, e := unix.Syscall(unix.SYS_MSGGET, uintptr(unix.IPC_PRIVATE), uintptr(unix.IPC_CREAT|0o600), 0)
	if e != 0 {
		t.Fatalf("msgget: %v", e)
	}
	want := map[string]int{"shm": shm, "sem": int(sem), "msg": int(msg)}
	objs, err := SysVIPCObjects()
	if err != nil {
		t.Fatal(err)
	}
	me := uint32(os.Getuid())
	got := map[string]IPCObject{}
	for _, o := range objs {
		if want[o.Kind] == o.ID {
			got[o.Kind] = o
		}
	}
	for kind, id := range want {
		o, ok := got[kind]
		if !ok || !o.Matches(me) {
			t.Fatalf("%s %d not listed as ours: %+v", kind, id, o)
		}
		if err := RemoveSysVIPC(o); err != nil {
			t.Fatalf("remove %s: %v", kind, err)
		}
		if err := RemoveSysVIPC(o); err != nil {
			t.Fatalf("remove %s again: %v", kind, err)
		}
	}
	objs, err = SysVIPCObjects()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range objs {
		if want[o.Kind] == o.ID {
			t.Fatalf("%s still listed after IPC_RMID", o)
		}
	}
}
