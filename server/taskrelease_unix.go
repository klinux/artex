//go:build unix

package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
)

// The platform steps of a release (taskrelease.go) and the start-up sweep.

// sweepWalk is the walk of the release cleanup and of the start-up sweep: every
// writable mount (design 5.1). Tests point it at their own trees.
var sweepWalk = execid.MountWalk

// sweepDisposable is the mount-aware deletion policy of the release cleanup
// (execid.Disposable): the only places, besides the uid's own directories,
// where the uid's inodes are deleted — inside an approved root and on the same
// mount as that root, so a volume mounted under /tmp or /dev/shm stays
// scan-only. Tests point it at their own trees and mount tables.
var sweepDisposable = execid.MountDisposable

// sweepMqueues lists the mqueue mounts whose queues the IPC step removes.
var sweepMqueues = execid.MqueueMounts

func defaultReleaseSteps() releaseSteps {
	return releaseSteps{reap: reapExecUID, ipc: releaseIPC, files: releaseFiles, sweeper: mountSweeper{}}
}

// execIPCRemoveArg is the argv marker of the IPC shim:
// artex __artex-exec-ipcrm <uid> [<mqueue mount>...].
const execIPCRemoveArg = "__artex-exec-ipcrm"

// releaseIPC removes the SysV IPC objects and POSIX message queues of uid, then
// checks as root that no SysV object of the uid (owner or creator, uid or gid)
// is left. IPC_RMID needs the owner, the creator or CAP_SYS_ADMIN, which the
// server does not have in Docker, so the removal runs in a child dropped to the
// uid; it cannot remove an object of another owner that only carries the uid's
// gid, which then stays and fails the check. Message queues left behind are
// found by the file step (the mqueue mount is a writable mount).
func releaseIPC(_ context.Context, uid uint32) error {
	if uid == 0 {
		return errors.New("refusing to clean the IPC objects of uid 0")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	mq, err := sweepMqueues()
	if err != nil {
		return fmt.Errorf("list the mqueue mounts: %w", err)
	}
	c := exec.Command(self, append([]string{execIPCRemoveArg, uidName(uid)}, mq...)...)
	c.Env = []string{}
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("remove the IPC objects of uid %d: %v: %s", uid, err, strings.TrimSpace(string(out)))
	}
	objs, err := execid.SysVIPCObjects()
	if err != nil {
		return fmt.Errorf("verify the IPC cleanup of uid %d: %w", uid, err)
	}
	var left []string
	for _, o := range objs {
		if o.Matches(uid) {
			left = append(left, o.String())
		}
	}
	if len(left) > 0 {
		return fmt.Errorf("SysV IPC object(s) of uid %d left: %s", uid, strings.Join(left, ", "))
	}
	return nil
}

// runIPCRemoveShim is the IPC child: it drops to uid for good, removes every
// SysV object whose owner or creator is uid, and unlinks the uid's queues in the
// mqueue mounts given. An error is reported, the server's check decides.
func runIPCRemoveShim(args []string) {
	runtime.LockOSThread()
	if len(args) < 1 {
		shimFail(errors.New("ipc shim needs <uid>"))
	}
	uid, err := strconv.Atoi(args[0])
	if err != nil || uid <= 0 {
		shimFail(errors.New("ipc shim: malformed uid"))
	}
	if err := setNoNewPrivsFn(); err != nil {
		shimFail(err)
	}
	if err := dropTo(uid, uid); err != nil {
		shimFail(err)
	}
	if os.Geteuid() == 0 || os.Getuid() != uid {
		shimFail(errors.New("ipc shim: the drop did not take effect"))
	}
	var errs []string
	objs, err := execid.SysVIPCObjects()
	if err != nil {
		shimFail(err)
	}
	for _, o := range objs {
		if o.UID != uint32(uid) && o.CUID != uint32(uid) {
			continue
		}
		if err := execid.RemoveSysVIPC(o); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", o, err))
		}
	}
	for _, dir := range args[1:] {
		entries, err := os.ReadDir(dir)
		if err != nil {
			errs = append(errs, fmt.Sprintf("list %s: %v", dir, err))
			continue
		}
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			fi, err := os.Lstat(p)
			if err != nil {
				continue
			}
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid == uint32(uid) {
				if err := syscall.Unlink(p); err != nil && !errors.Is(err, syscall.ENOENT) {
					errs = append(errs, fmt.Sprintf("unlink %s: %v", p, err))
				}
			}
		}
	}
	if len(errs) > 0 {
		shimFail(errors.New(strings.Join(errs, "; ")))
	}
	os.Exit(0)
}

// releaseFiles is the file step of a release (design 5.1, "Destructive
// policy"). The uid's home, temp and script directories (exec-homes/<uid>,
// exec-tmp/<uid>, exec-scripts/<uid> of the data directory) are removed whole:
// ARTEX made them for the uid alone (modes 0700, 0700 and 0750 root:<uid>), so
// only the uid and the server could put anything in them. The scope's
// directories are made root-only (they keep the scope's files: a delete without
// its files, a restore takes them over with a fresh uid). Then every writable
// mount is walked: under the disposable roots (sweepDisposable: /tmp, /var/tmp,
// /dev/shm, the mqueue mounts) the inodes of the uid or its gid are removed, and
// only those; everywhere else (the data directory, skills, keys, any operator
// volume) the walk is scan-only, and an inode of the uid found there fails the
// step with its path, untouched: deleting it would hide what the uid did, and
// giving it to root would legitimise content nobody approved. So does an inode
// that could not be removed.
func releaseFiles(ctx context.Context, l *taskLayout, scope pgdb.TargetScopeRef, uid uint32) error {
	if uid == 0 {
		return errors.New("refusing to clean the files of uid 0")
	}
	name := uidName(uid)
	for _, d := range []string{l.path(execHomesDir, name), l.path(execTmpDir, name), l.path(execScriptDir, name)} {
		if err := os.RemoveAll(d); err != nil {
			return fmt.Errorf("remove %s: %w", d, err)
		}
	}
	l.prepared.Delete(uid)
	if err := l.disownScope(scope); err != nil {
		return fmt.Errorf("make the directories of %s root-only: %w", scopeLabel(scope), err)
	}
	w, err := sweepWalk()
	if err != nil {
		return fmt.Errorf("list the writable mounts: %w", err)
	}
	policy, err := sweepDisposable()
	if err != nil {
		return fmt.Errorf("list the disposable roots: %w", err)
	}
	removed, left, err := execid.RemoveOwned(ctx, w, uid, policy.Contains)
	if len(removed) > 0 {
		log.Printf("[isolation] uid %d: removed %d entries it left in the disposable roots (first %s)", uid, len(removed), removed[0].Path)
	}
	if err != nil {
		return fmt.Errorf("sweep the writable mounts: %w", err)
	}
	if len(left) > 0 {
		return fmt.Errorf("%d inode(s) of uid %d left: %s", len(left), uid, describeOwned(left, 5))
	}
	return nil
}

func describeOwned(list []execid.Owned, max int) string {
	var parts []string
	for i, o := range list {
		if i == max {
			parts = append(parts, fmt.Sprintf("and %d more", len(list)-max))
			break
		}
		s := o.Path
		if o.Err != nil {
			s += " (" + o.Err.Error() + ")"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", ")
}

// mountSweeper is the start-up sweep of design 5.1: a uid released in an
// earlier epoch is clean when no inode of any writable mount is owned by it or
// its gid, no process runs with it, and no SysV IPC object carries it. One walk
// covers every candidate. Any error proves nothing.
type mountSweeper struct{}

func (mountSweeper) Sweep(ctx context.Context, uids []uint32) (map[uint32]bool, error) {
	if len(uids) == 0 {
		return nil, nil
	}
	ids := map[uint32]bool{}
	for _, u := range uids {
		if u != 0 {
			ids[u] = true
		}
	}
	dirty := map[uint32]string{}
	w, err := sweepWalk()
	if err != nil {
		return nil, err
	}
	owned, err := execid.FindOwned(ctx, w, ids)
	if err != nil {
		return nil, err
	}
	for _, o := range owned {
		for u := range ids {
			if o.Matches(u) && dirty[u] == "" {
				dirty[u] = "inode " + o.Path
			}
		}
	}
	objs, err := execid.SysVIPCObjects()
	if err != nil {
		return nil, err
	}
	for _, o := range objs {
		for u := range ids {
			if o.Matches(u) && dirty[u] == "" {
				dirty[u] = o.String()
			}
		}
	}
	for u := range ids {
		procs, err := processesOfUID(u)
		if err != nil {
			return nil, err
		}
		if len(procs) > 0 && dirty[u] == "" {
			dirty[u] = fmt.Sprintf("process %d", procs[0])
		}
	}
	clean := map[uint32]bool{}
	for u := range ids {
		if why, bad := dirty[u]; bad {
			log.Printf("[isolation] sweep: uid %d stays released, it still has %s", u, why)
			continue
		}
		clean[u] = true
	}
	return clean, nil
}
