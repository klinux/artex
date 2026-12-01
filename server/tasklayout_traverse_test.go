//go:build unix

package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// traverseBase makes a test directory of the test's own, 0755, and skips
// when a directory above it is not searchable by others: the test never
// changes a directory it did not create.
func traverseBase(t *testing.T) string {
	t.Helper()
	base, err := os.MkdirTemp("", "artex-traverse-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}
	for dir := filepath.Dir(real); ; dir = filepath.Dir(dir) {
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o001 == 0 {
			t.Skipf("%s is not searchable by others; the test does not change it", dir)
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	return real
}

// mkdirMode creates dir with mode. Every directory it has to create on the way
// is set 0755 explicitly, so the tree does not depend on the umask (under
// umask 077, os.MkdirAll would leave them 0700).
func mkdirMode(t *testing.T, dir string, mode os.FileMode) {
	t.Helper()
	var missing []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil {
			break
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		missing = append(missing, d)
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := os.Mkdir(missing[i], 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(missing[i], 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// TestEnsureTraversable: a data directory created 0700 gets only the others'
// search bit; a directory above it without the bit is refused, not changed.
func TestEnsureTraversable(t *testing.T) {
	base := traverseBase(t)
	data := filepath.Join(base, "data")
	mkdirMode(t, data, 0o700)
	if err := ensureTraversable(data); err != nil {
		t.Fatal(err)
	}
	if got := modeOf(t, data); got != 0o701 {
		t.Fatalf("data directory mode %#o, want 0701 (search only, no read)", got)
	}
	// Already searchable: left as is.
	mkdirMode(t, data, 0o711)
	if err := ensureTraversable(data); err != nil {
		t.Fatal(err)
	}
	if got := modeOf(t, data); got != 0o711 {
		t.Fatalf("a searchable data directory was changed to %#o", got)
	}

	// A parent without the bit is the operator's: refused, untouched.
	parent := filepath.Join(base, "private")
	inner := filepath.Join(parent, "data")
	mkdirMode(t, inner, 0o755)
	mkdirMode(t, parent, 0o700)
	t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })
	err := ensureTraversable(inner)
	if err == nil || !strings.Contains(err.Error(), parent) {
		t.Fatalf("want an error naming %s, got %v", parent, err)
	}
	if got := modeOf(t, parent); got != 0o700 {
		t.Fatalf("the parent was changed to %#o", got)
	}
}

// TestEnsureTraversableSymlink: through a symlink, the parents of the target
// are checked too, and a missing bit is added on the target.
func TestEnsureTraversableSymlink(t *testing.T) {
	base := traverseBase(t)
	// The link's own parents are fine; the target sits under a 0700 directory.
	private := filepath.Join(base, "srv", "private")
	target := filepath.Join(private, "data")
	mkdirMode(t, target, 0o711)
	mkdirMode(t, private, 0o700)
	t.Cleanup(func() { _ = os.Chmod(private, 0o755) })
	link := filepath.Join(base, "app", "data")
	mkdirMode(t, filepath.Dir(link), 0o755)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	err := ensureTraversable(link)
	if err == nil || !strings.Contains(err.Error(), private) {
		t.Fatalf("want an error naming the target's parent %s, got %v", private, err)
	}
	if got := modeOf(t, private); got != 0o700 {
		t.Fatalf("the target's parent was changed to %#o", got)
	}

	// A searchable path to the target: the missing bit goes on the target.
	open := filepath.Join(base, "srv", "open", "data")
	mkdirMode(t, open, 0o700)
	link2 := filepath.Join(base, "app", "data2")
	if err := os.Symlink(open, link2); err != nil {
		t.Fatal(err)
	}
	if err := ensureTraversable(link2); err != nil {
		t.Fatal(err)
	}
	if got := modeOf(t, open); got != 0o701 {
		t.Fatalf("the target mode is %#o, want 0701", got)
	}
}

// TestEnsureTraversableSymlinkChain: link1 -> dirA/link2 -> dirB/data. dirA
// and the parents of link1 are fine; dirB's parent is 0700. Neither the path
// as written nor the final resolved path's lexical parents alone show that
// the lookup crosses link2's directory and then dirB's 0700 parent: the walk
// must.
func TestEnsureTraversableSymlinkChain(t *testing.T) {
	base := traverseBase(t)
	hidden := filepath.Join(base, "hidden")
	dirB := filepath.Join(hidden, "dirB")
	data := filepath.Join(dirB, "data")
	mkdirMode(t, data, 0o711)
	dirA := filepath.Join(base, "open", "dirA")
	mkdirMode(t, dirA, 0o755)
	link2 := filepath.Join(dirA, "link2")
	if err := os.Symlink(data, link2); err != nil {
		t.Fatal(err)
	}
	link1 := filepath.Join(base, "app", "link1")
	mkdirMode(t, filepath.Dir(link1), 0o755)
	// Relative first hop, so the walk splices it from link1's directory.
	rel, err := filepath.Rel(filepath.Dir(link1), link2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, link1); err != nil {
		t.Fatal(err)
	}

	crossed, final, err := lookupDirs(link1)
	if err != nil {
		t.Fatal(err)
	}
	if final != data {
		t.Fatalf("final %s, want %s", final, data)
	}
	for _, want := range []string{filepath.Dir(link1), dirA, hidden, dirB} {
		found := false
		for _, d := range crossed {
			found = found || d == want
		}
		if !found {
			t.Errorf("crossed %v lacks %s", crossed, want)
		}
	}

	// Everything searchable: passes.
	if err := ensureTraversable(link1); err != nil {
		t.Fatal(err)
	}
	// dirB's parent closed: refused, naming it, and left untouched.
	mkdirMode(t, hidden, 0o700)
	t.Cleanup(func() { _ = os.Chmod(hidden, 0o755) })
	err = ensureTraversable(link1)
	if err == nil || !strings.Contains(err.Error(), hidden+" has mode") {
		t.Fatalf("want an error naming %s, got %v", hidden, err)
	}
	if got := modeOf(t, hidden); got != 0o700 {
		t.Fatalf("dirB's parent was changed to %#o", got)
	}
	// dirA (holding the intermediate link) closed: refused too.
	_ = os.Chmod(hidden, 0o755)
	mkdirMode(t, dirA, 0o700)
	t.Cleanup(func() { _ = os.Chmod(dirA, 0o755) })
	err = ensureTraversable(link1)
	if err == nil || !strings.Contains(err.Error(), dirA+" has mode") {
		t.Fatalf("want an error naming %s, got %v", dirA, err)
	}
}

// TestEnsureTraversableSymlinkLoop: a loop is an error, not a hang.
func TestEnsureTraversableSymlinkLoop(t *testing.T) {
	base := traverseBase(t)
	a, b := filepath.Join(base, "a"), filepath.Join(base, "b")
	if err := os.Symlink(b, a); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(a, b); err != nil {
		t.Fatal(err)
	}
	err := ensureTraversable(a)
	if err == nil || !strings.Contains(err.Error(), "too many levels of symbolic links") {
		t.Fatalf("want a symlink loop error, got %v", err)
	}
}
