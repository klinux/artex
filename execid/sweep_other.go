//go:build !linux

package execid

import "context"

// Walk is a set of trees to search for the inodes of executor uids.
type Walk struct {
	Roots []string
	Skip  map[string]bool
}

// MountWalk: no sweep outside Linux.
func MountWalk() (Walk, error) { return Walk{}, ErrSweepUnsupported }

// MountDisposable: no sweep outside Linux.
func MountDisposable() (Disposable, error) { return Disposable{}, ErrSweepUnsupported }

// MqueueMounts: no sweep outside Linux.
func MqueueMounts() ([]string, error) { return nil, ErrSweepUnsupported }

// FindOwned: no sweep outside Linux.
func FindOwned(context.Context, Walk, map[uint32]bool) ([]Owned, error) {
	return nil, ErrSweepUnsupported
}

// RemoveOwned: no sweep outside Linux.
func RemoveOwned(context.Context, Walk, uint32, func(string) bool) ([]Owned, []Owned, error) {
	return nil, nil, ErrSweepUnsupported
}

// SysVIPCObjects: no sweep outside Linux.
func SysVIPCObjects() ([]IPCObject, error) { return nil, ErrSweepUnsupported }

// RemoveSysVIPC: no sweep outside Linux.
func RemoveSysVIPC(IPCObject) error { return ErrSweepUnsupported }
