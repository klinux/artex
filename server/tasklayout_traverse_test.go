//go:build unix

package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEnsureTraversable: a data directory created 0700 gets only the others'
// search bit; a parent without it is refused, not changed.
func TestEnsureTraversable(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	// The test's own temporary parents may be 0700: open them for the test.
	for dir := filepath.Dir(base); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if mode := fi.Mode().Perm(); mode&0o001 == 0 {
			if err := os.Chmod(dir, mode|0o001); err != nil {
				t.Skipf("a parent of the test directory is not searchable and not ours: %s", dir)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, mode) })
		}
	}
	data := filepath.Join(base, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureTraversable(data); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o701 {
		t.Fatalf("data directory mode %#o, want 0701 (search only, no read)", got)
	}
	// Already searchable: left as is.
	if err := os.Chmod(data, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := ensureTraversable(data); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(data); fi.Mode().Perm() != 0o711 {
		t.Fatalf("a searchable data directory was changed to %#o", fi.Mode().Perm())
	}

	// A parent without the bit is the operator's: refused, untouched.
	parent := filepath.Join(base, "private")
	inner := filepath.Join(parent, "data")
	if err := os.MkdirAll(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })
	err = ensureTraversable(inner)
	if err == nil || !strings.Contains(err.Error(), parent) {
		t.Fatalf("want an error naming %s, got %v", parent, err)
	}
	if fi, _ := os.Stat(parent); fi.Mode().Perm() != 0o700 {
		t.Fatalf("the parent was changed to %#o", fi.Mode().Perm())
	}
}
