//go:build unix

package agent

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const (
	normaBaseMode    = 0o711
	normaSessionMode = 0o750
)

var normaBaseMu sync.Mutex

// normaBase is Norma's background-task base directory (tool.baseTaskDir).
func normaBase() string { return filepath.Join(os.TempDir(), "norma") }

// prepareNormaBase makes <TMPDIR>/norma a root:root 0711 directory before Norma
// uses it. Anything else at that path (a directory, file or symlink an agent uid
// created first, e.g. left in a /tmp that survived a restart) is removed: the
// server writes the output files there as root. Only with per-scope identities
// and as root; otherwise Norma's own MkdirAll applies, as before.
func prepareNormaBase() {
	if !ScopedIdentities() || os.Geteuid() != 0 {
		return
	}
	normaBaseMu.Lock()
	defer normaBaseMu.Unlock()
	base := normaBase()
	if err := ensureRootDir(base, normaBaseMode); err != nil {
		slog.Warn("[agent] Norma task directory", "path", base, "err", err)
	}
}

func ensureRootDir(path string, mode os.FileMode) error {
	fi, err := os.Lstat(path)
	if err == nil {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !fi.IsDir() || !ok || st.Uid != 0 {
			if err := os.RemoveAll(path); err != nil {
				return err
			}
			err = fs.ErrNotExist
		}
	}
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(path, mode); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	} else if err != nil {
		return err
	}
	return fixDirOwner(path, 0, mode)
}

// fixDirOwner sets the owner (root:gid) and mode of the directory path, opened
// without following a symlink.
func fixDirOwner(path string, gid int, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
		return errors.New("not owned by root")
	}
	if err := f.Chown(0, gid); err != nil {
		return err
	}
	return f.Chmod(mode)
}

// shareNormaSession gives the session's directories to the gid of the run's
// scope: root:T 0750. Nothing happens without per-scope identities, for a run
// without one, or when the session has no background-task directory.
func shareNormaSession(ctx context.Context, sessionID string) {
	if sessionID == "" || os.Geteuid() != 0 {
		return
	}
	id, ok, err := ScopeIdentityFromContext(ctx)
	if !ok || err != nil {
		return
	}
	dir := filepath.Join(normaBase(), sessionID)
	for _, p := range []string{dir, filepath.Join(dir, "tasks")} {
		if err := fixDirOwner(p, int(id.GID), normaSessionMode); err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("[agent] Norma session directory", "path", p, "err", err)
		}
	}
}
