package execid

import (
	"context"
	"errors"
)

// Epoch identifies one container lifetime (design 5.1). A uid released in the
// current epoch is never handed out again in it; one released in an earlier
// epoch becomes free only after a Sweeper proves it left nothing behind.
//
// The epoch is derived from the IPC namespace inode, the kernel boot id and the
// start time of PID 1, not from the server's own start time: in the image PID 1
// is start.sh, which relaunches a crashed server inside the same container, and
// /dev/shm, SysV IPC, /tmp and any orphaned agent process survive such a
// relaunch. Only a new container (new PID 1, new IPC namespace) is a new epoch.
type Epoch string

// ErrNoEpoch is returned where the platform cannot identify the container
// lifetime. Per-task identities are refused then (fail closed).
var ErrNoEpoch = errors.New("task isolation: cannot identify the container epoch on this platform")

// CurrentEpoch identifies the running container's lifetime.
func CurrentEpoch() (Epoch, error) { return currentEpoch() }

// Sweeper decides which uids released in an earlier epoch left nothing behind
// (design 5.1: no inode owned by the uid or its gid in any writable mount of
// /proc/self/mountinfo, no process, no IPC object). Sweep returns the uids it
// proved clean; a uid it cannot vouch for is left out. An error means
// nothing was proven and every uid stays released.
type Sweeper interface {
	Sweep(ctx context.Context, uids []uint32) (clean map[uint32]bool, err error)
}

// NotCleanSweeper proves no uid clean, so no uid is ever reused (the P1a
// default; the server installs the writable-mount sweep).
type NotCleanSweeper struct{}

// Sweep proves nothing.
func (NotCleanSweeper) Sweep(context.Context, []uint32) (map[uint32]bool, error) { return nil, nil }
