//go:build linux

package agent

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
)

func ownerOf(t *testing.T, path string) (uint32, uint32, os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return st.Uid, st.Gid, fi.Mode()
}

// TestNormaSessionDirOwnedByScopeAsRoot: under per-scope identities Norma's base
// is root:root 0711 (a squatted one is replaced) and a session's directories are
// root:T 0750; without a scope identity nothing changes.
func TestNormaSessionDirOwnedByScopeAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	base := filepath.Join(tmp, "norma")
	// An agent uid got there first, with a symlink to a file of root's.
	victim := filepath.Join(tmp, "victim")
	if err := os.WriteFile(victim, []byte("root's\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(base, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(base, "planted")); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(base, 24500, 24500); err != nil {
		t.Fatal(err)
	}
	const gid = 24501
	SetScopeIdentityResolver(func(ExecScope) (ScopeIdentity, error) {
		return ScopeIdentity{UID: gid, GID: gid}, nil
	})
	defer SetScopeIdentityResolver(nil)

	ctx := WithRunInfo(context.Background(), RunInfo{SessionID: "conv-7"})
	s := newAgentSession(ctx, agentcore.Options{SessionID: "conv-7"})
	defer s.Close()
	if uid, g, mode := ownerOf(t, base); uid != 0 || g != 0 || mode != os.ModeDir|0o711 {
		t.Fatalf("base: %d:%d %v", uid, g, mode)
	}
	if _, err := os.Lstat(filepath.Join(base, "planted")); !os.IsNotExist(err) {
		t.Fatalf("the squatted base was kept: %v", err)
	}
	if data, _ := os.ReadFile(victim); string(data) != "root's\n" {
		t.Fatal("the symlink target was touched")
	}
	for _, p := range []string{filepath.Join(base, "conv-7"), filepath.Join(base, "conv-7", "tasks")} {
		if uid, g, mode := ownerOf(t, p); uid != 0 || g != gid || mode != os.ModeDir|0o750 {
			t.Fatalf("%s: %d:%d %v", p, uid, g, mode)
		}
	}

	// Without a scope identity: Norma's own modes.
	SetScopeIdentityResolver(nil)
	s2 := newAgentSession(context.Background(), agentcore.Options{SessionID: "plain"})
	defer s2.Close()
	if _, g, _ := ownerOf(t, filepath.Join(base, "plain")); g != 0 {
		t.Fatalf("a session without a scope got gid %d", g)
	}
}
