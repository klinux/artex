//go:build linux

package execid

import (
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

	keep := func(p string) bool { return strings.HasPrefix(p, filepath.Join(tree, "kept")) }
	removed, left, err := RemoveOwned(t.Context(), w, me, keep)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range removed {
		names = append(names, strings.TrimPrefix(r.Path, tree+"/"))
	}
	sort.Strings(names)
	if strings.Join(names, " ") != "a link top" {
		t.Fatalf("removed %v", names)
	}
	// The walk root (a mount point in production) and the kept tree are reported.
	if len(left) != 4 {
		t.Fatalf("left: %+v", left)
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
