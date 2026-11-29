//go:build linux

package execid

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Walk is a set of trees to search for the inodes of executor uids.
type Walk struct {
	// Roots are walked one by one, each without leaving its filesystem.
	Roots []string
	// Skip are absolute paths never entered from a parent: the other mount
	// points, walked as their own root when they are writable.
	Skip map[string]bool
}

// MountWalk is the walk of every writable mount of /proc/self/mountinfo
// (design 5.1). Every mount point, writable or not, is skipped when met inside
// another mount: a writable one is walked as its own root, and a read-only or
// pseudo one holds nothing to find.
func MountWalk() (Walk, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return Walk{}, fmt.Errorf("read the mount table: %w", err)
	}
	mounts, err := ParseMountInfo(data)
	if err != nil {
		return Walk{}, err
	}
	return walkOfMounts(mounts), nil
}

func walkOfMounts(mounts []Mount) Walk {
	w := Walk{Skip: map[string]bool{}}
	seen := map[string]bool{}
	for _, m := range mounts {
		p := filepath.Clean(m.Point)
		w.Skip[p] = true
		if m.Writable() && !seen[p] {
			seen[p] = true
			w.Roots = append(w.Roots, p)
		}
	}
	// A mount point can be mounted over (the last entry wins); a later
	// read-only mount on the same point hides the writable one below it, which
	// cannot be reached anyway.
	var roots []string
	for _, p := range w.Roots {
		last := Mount{}
		for _, m := range mounts {
			if filepath.Clean(m.Point) == p {
				last = m
			}
		}
		if last.Writable() {
			roots = append(roots, p)
		}
	}
	w.Roots = roots
	return w
}

// MqueueMounts lists the mount points of the POSIX message queue filesystem.
func MqueueMounts() ([]string, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("read the mount table: %w", err)
	}
	mounts, err := ParseMountInfo(data)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range mounts {
		if m.FSType == "mqueue" && !m.ReadOnly {
			out = append(out, m.Point)
		}
	}
	return out, nil
}

// FindOwned returns every inode of the walk whose uid or gid is in ids. Any
// error that is not an inode vanishing meanwhile fails the search: a tree that
// could not be read was not proven clean.
func FindOwned(ctx context.Context, w Walk, ids map[uint32]bool) ([]Owned, error) {
	var out []Owned
	err := w.each(ctx, func(dir int, name, path string, st *unix.Stat_t) (bool, error) {
		if ids[st.Uid] || ids[st.Gid] {
			out = append(out, Owned{Path: path, UID: st.Uid, GID: st.Gid, Dir: st.Mode&unix.S_IFMT == unix.S_IFDIR})
		}
		return true, nil
	})
	return out, err
}

// RemoveOwned removes every inode of the walk owned by id (uid or gid): a
// directory with everything it holds. Under the paths keep reports true for (the
// data directory, whose files are handled by the layout) matching inodes are only
// reported, in left. An inode that cannot be removed is reported in left with
// its error. err is a failure of the walk itself.
func RemoveOwned(ctx context.Context, w Walk, id uint32, keep func(path string) bool) (removed, left []Owned, err error) {
	err = w.each(ctx, func(dir int, name, path string, st *unix.Stat_t) (bool, error) {
		if st.Uid != id && st.Gid != id {
			return true, nil
		}
		o := Owned{Path: path, UID: st.Uid, GID: st.Gid, Dir: st.Mode&unix.S_IFMT == unix.S_IFDIR}
		if dir < 0 || (keep != nil && keep(path)) {
			// A walk root itself (a mount point) is never removed.
			if dir < 0 {
				o.Err = errors.New("a mount point is owned by the uid")
			} else {
				o.Err = errors.New("kept: inside the data directory")
			}
			left = append(left, o)
			return true, nil
		}
		if rerr := removeAt(dir, name, st.Dev); rerr != nil {
			o.Err = rerr
			left = append(left, o)
			return false, nil
		}
		removed = append(removed, o)
		return false, nil
	})
	return removed, left, err
}

// visitFn sees one inode: dir is the open parent (-1 for a walk root), name the
// entry in it. It returns whether to descend into a directory.
type visitFn func(dir int, name, path string, st *unix.Stat_t) (bool, error)

func (w Walk) each(ctx context.Context, visit visitFn) error {
	for _, root := range w.Roots {
		if err := w.walkRoot(ctx, root, visit); err != nil {
			return err
		}
	}
	return nil
}

func gone(err error) bool { return errors.Is(err, unix.ENOENT) }

func (w Walk) walkRoot(ctx context.Context, root string, visit visitFn) error {
	var st unix.Stat_t
	if err := unix.Lstat(root, &st); err != nil {
		if gone(err) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", root, err)
	}
	descend, err := visit(-1, "", root, &st)
	if err != nil || !descend || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return err
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if gone(err) {
			return nil
		}
		return fmt.Errorf("open %s: %w", root, err)
	}
	return w.walkDir(ctx, fd, root, st.Dev, visit)
}

// walkDir walks the open directory fd (and closes it). Every entry is looked up
// relative to its open parent without following a symlink, and only entries of
// the same filesystem are entered.
func (w Walk) walkDir(ctx context.Context, fd int, path string, dev uint64, visit visitFn) error {
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return fmt.Errorf("list %s: %w", path, err)
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		child := filepath.Join(path, name)
		if w.Skip[child] {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if gone(err) {
				continue
			}
			return fmt.Errorf("stat %s: %w", child, err)
		}
		if st.Dev != dev {
			continue // another filesystem mounted here
		}
		descend, err := visit(fd, name, child, &st)
		if err != nil {
			return err
		}
		if !descend || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		cfd, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if gone(err) {
				continue
			}
			return fmt.Errorf("open %s: %w", child, err)
		}
		if err := w.walkDir(ctx, cfd, child, dev, visit); err != nil {
			return err
		}
	}
	return nil
}

// removeAt removes the entry name of the open directory dir; a directory is
// emptied first, relative to its own descriptor, without following a symlink
// and without leaving the filesystem dev.
func removeAt(dir int, name string, dev uint64) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if gone(err) {
			return nil
		}
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		if err := unix.Unlinkat(dir, name, 0); err != nil && !gone(err) {
			return err
		}
		return nil
	}
	if st.Dev != dev {
		return fmt.Errorf("%s is another filesystem", name)
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if gone(err) {
			return nil
		}
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	names, err := f.Readdirnames(-1)
	if err != nil {
		f.Close()
		return err
	}
	var errs []string
	for _, n := range names {
		if err := removeAt(fd, n, dev); err != nil {
			errs = append(errs, n+": "+err.Error())
		}
	}
	f.Close()
	if len(errs) > 0 {
		return fmt.Errorf("cannot empty it: %s", strings.Join(errs, "; "))
	}
	if err := unix.Unlinkat(dir, name, unix.AT_REMOVEDIR); err != nil && !gone(err) {
		return err
	}
	return nil
}

// SysVIPCObjects lists the SysV shared memory segments, semaphore sets and
// message queues of the IPC namespace. A kernel without SysV IPC has no
// /proc/sysvipc and so no object.
func SysVIPCObjects() ([]IPCObject, error) {
	var out []IPCObject
	for _, kind := range []string{"shm", "sem", "msg"} {
		data, err := os.ReadFile("/proc/sysvipc/" + kind)
		if errors.Is(err, os.ErrNotExist) {
			if _, serr := os.Stat("/proc/self"); serr != nil {
				return nil, fmt.Errorf("no /proc to list SysV IPC objects: %w", serr)
			}
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read /proc/sysvipc/%s: %w", kind, err)
		}
		objs, err := ParseSysVIPC(kind, data)
		if err != nil {
			return nil, err
		}
		out = append(out, objs...)
	}
	return out, nil
}

// RemoveSysVIPC removes the SysV object (IPC_RMID). Only its owner, its creator
// or a process with CAP_SYS_ADMIN may do so: the server, root without that
// capability in Docker, runs it in a child dropped to the uid.
func RemoveSysVIPC(o IPCObject) error {
	var err error
	switch o.Kind {
	case "shm":
		_, err = unix.SysvShmCtl(o.ID, unix.IPC_RMID, nil)
	case "sem":
		_, _, e := unix.Syscall(unix.SYS_SEMCTL, uintptr(o.ID), 0, uintptr(unix.IPC_RMID))
		if e != 0 {
			err = e
		}
	case "msg":
		_, _, e := unix.Syscall(unix.SYS_MSGCTL, uintptr(o.ID), uintptr(unix.IPC_RMID), 0)
		if e != 0 {
			err = e
		}
	default:
		return fmt.Errorf("unknown SysV IPC kind %q", o.Kind)
	}
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EIDRM) {
		return nil // removed meanwhile
	}
	return err
}
