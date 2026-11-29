//go:build unix

package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/agent"
)

// isolationProbeDir is the scratch directory of the per-task self-test.
const isolationProbeDir = ".isolation-probe"

// TaskIsolationSelfTest extends the start-up self-test to the per-task layout
// (design 7, "Isolation self-test extension"): a probe started through the Bash
// shim as one task uid A, the way a task's Bash starts (its identity in BashEnv),
// must not read the server's secrets, must write its own run directory, and must
// not read, write or list the run directory and spill of another task uid B nor
// signal or inspect a process running as B; the file tools as A must not open B's
// files either. A and B are the two highest uids of the range never handed out:
// they are borrowed, everything they ran is reaped and verified gone, and their
// scratch directories are removed, so a later allocation finds them unused.
//
// With the shared layout it does nothing (IsolationSelfTest covers it).
func TaskIsolationSelfTest(ctx context.Context, m *Manager, priv ExecPrivilege, t IsolationTargets) error {
	if !priv.Enabled || !m.PerTaskLayout() {
		return nil
	}
	l := m.identities.layout
	uids, err := m.pg.UnusedExecUIDs(ctx, l.rng.Low, l.rng.High, 2)
	if err != nil {
		return fmt.Errorf("pick the probe uids: %w", err)
	}
	if len(uids) < 2 {
		return fmt.Errorf("the per-task self-test needs two never-used uids in %s; restart ARTEX in a new container to recycle executor ids", l.rng)
	}
	a, b := uids[0], uids[1]
	root := l.path(isolationProbeDir)
	if err := os.RemoveAll(root); err != nil {
		return err
	}
	defer os.RemoveAll(root)
	if err := makeChildDir(l.dataDir, isolationProbeDir, 0, 0, ptParentMode); err != nil {
		return err
	}
	runA, runB, spillB := filepath.Join(root, "a"), filepath.Join(root, "b"), filepath.Join(root, "b-spill")
	for _, d := range []struct {
		name string
		gid  uint32
		mode os.FileMode
	}{{"a", a, ptRunDirMode}, {"b", b, ptRunDirMode}, {"b-spill", b, ptSpillDirMode}} {
		if err := makeChildDir(root, d.name, 0, int(d.gid), d.mode); err != nil {
			return err
		}
	}
	fileB, spillFileB := filepath.Join(runB, "secret"), filepath.Join(spillB, "output")
	for _, f := range []struct {
		path     string
		uid, gid uint32
		mode     os.FileMode
	}{{fileB, b, b, 0o660}, {spillFileB, 0, b, 0o640}} {
		if err := os.WriteFile(f.path, []byte("task b\n"), 0o600); err != nil {
			return err
		}
		if err := os.Chown(f.path, int(f.uid), int(f.gid)); err != nil {
			return err
		}
		if err := os.Chmod(f.path, f.mode); err != nil {
			return err
		}
	}
	defer func() {
		for _, uid := range uids {
			if err := reapExecUID(uid); err != nil {
				fmt.Fprintf(os.Stderr, "[isolation] self-test: %v\n", err)
			}
		}
	}()

	// A process of task B, started like a custom tool of B (drop shim).
	privB := ExecPrivilege{Enabled: true, UID: b, GID: b}
	name, args, err := execDropCommand(privB, "sleep", []string{"300"})
	if err != nil {
		return err
	}
	victim := exec.Command(name, args...)
	victim.Env = agentProcessEnv(priv)
	victim.Dir = "/"
	if err := victim.Start(); err != nil {
		return fmt.Errorf("start the process of the second probe uid: %w", err)
	}
	defer func() {
		_ = victim.Process.Kill()
		_ = victim.Wait()
	}()

	privA := ExecPrivilege{Enabled: true, UID: a, GID: a}
	spec := isolationSpec(privA, t)
	spec.Unreadable = append(spec.Unreadable, fileB, spillFileB)
	spec.Unwritable = append(spec.Unwritable, runB, spillB)
	spec.Unlistable = append(spec.Unlistable, runB, spillB, l.path("tasks"), l.path("sessions"), l.path("spill", "tasks"))
	spec.Writable = []string{runA}
	spec.Foreign = []int{victim.Process.Pid}

	var failures []string
	rep, err := runIsolationProbe(spec, []string{
		envExecUID + "=" + execIDString(a), envExecGID + "=" + execIDString(a),
	})
	if err != nil {
		failures = append(failures, fmt.Sprintf("the task probe did not run through the Bash shim: %v", err))
	} else {
		failures = append(failures, rep.Failures...)
	}
	if agent.FileToolIdentitySupported() {
		for _, path := range append([]string{fileB, spillFileB}, spec.Unreadable...) {
			if _, err := os.Stat(path); err != nil {
				continue
			}
			var openErr error
			if err := agent.RunAsFileIdentity(agent.FileToolIdentity{UID: a, GID: a}, func() {
				f, err := os.Open(path)
				if err == nil {
					f.Close()
				}
				openErr = err
			}); err != nil {
				failures = append(failures, fmt.Sprintf("the file tool identity of a task cannot be applied: %v", err))
				break
			}
			if openErr == nil {
				failures = append(failures, fmt.Sprintf("the file tools of one task can read %s", path))
			}
		}
	}
	if len(failures) > 0 {
		return errors.New("per-task isolation: " + strings.Join(failures, "; "))
	}
	return nil
}
