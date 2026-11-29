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

// Sweeper decides whether a uid released in an earlier epoch left anything
// behind (design 5.1: every writable mount of /proc/self/mountinfo searched for
// inodes owned by the uid or its gid). Clean must return true only when the
// search completed and found nothing; any doubt is false.
type Sweeper interface {
	Clean(ctx context.Context, uid uint32) (bool, error)
}

// NotCleanSweeper reports every uid as not clean, so no uid is ever reused.
//
// TODO(P1c): replace with the writable-mount sweep of design 5.1
// (`find <mnt> -xdev \( -uid N -o -gid N \)` over the writable mounts, run at
// start-up before any agent process, in the background for large volumes).
type NotCleanSweeper struct{}

// Clean always reports false.
func (NotCleanSweeper) Clean(context.Context, uint32) (bool, error) { return false, nil }
