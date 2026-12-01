//go:build unix

package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
)

// The per-task layout on disk (design 5.3). Every directory below is root-owned
// unless said otherwise; T is the scope's uid (gid = uid).
//
//	<data>/tasks, <data>/sessions, <data>/spill{,/tasks,/sessions},
//	<data>/browser-profiles, <data>/exec-homes, <data>/exec-tmp,
//	<data>/exec-scripts                      root:root 0711 (traverse, no listing)
//	<data>/tasks/<id>                        root:T 0750
//	<data>/tasks/<id>/{main,i<N>}            root:T 2770, contents T:T, no "other" bits
//	<data>/sessions/conv-<id>                root:C 2770, contents C:C
//	<data>/spill/{tasks,sessions}/<scope>    root:T 0750, files root:T 0640
//	<data>/browser-profiles/<scope>          T:T 0700
//	<data>/exec-homes/<uid>                  T:T 0700 (HOME of the task's processes)
//	<data>/exec-tmp/<uid>                    T:T 0700 (TMPDIR)
//	<data>/exec-scripts/<uid>                root:T 0750, scripts root:T 0640
//
// The untasked executor (10001: MCP discovery, the self-test, untasked browser
// profiles) keeps <data>/exec-home and gets exec-tmp/<uid> and exec-scripts/<uid>.
// Deviation from the design, recorded there: the per-task homes live in
// exec-homes/<uid> instead of exec-home/<uid>, so the untasked executor's home
// (exec-home, 10001:10001 0700) is never re-owned and revert-layout does not have
// to move it back.
const (
	execHomesDir = "exec-homes"
	execTmpDir   = "exec-tmp"

	ptParentMode   = 0o711
	ptTaskDirMode  = 0o750
	ptRunDirMode   = 0o770 | os.ModeSetgid
	ptSpillDirMode = 0o750
	ptPrivateMode  = 0o700
)

// taskLayout is the per-task layout in force (ApplyTaskLayout).
type taskLayout struct {
	dataDir string // absolute
	legacy  ExecPrivilege
	rng     execid.UIDRange
	m       *Manager
	// knownUIDs are executor uids outside rng (revert-layout, which has no
	// range: every uid exec_identities handed out); see execOwner.
	knownUIDs map[uint32]struct{}
	// prepared holds the uids whose home, temp and script directories exist.
	prepared sync.Map // uint32 -> struct{}
}

// activeTaskLayout is the layout the process-wide hooks (the run-directory and
// spill makers, the browser profile root) consult.
var activeTaskLayout atomic.Pointer[taskLayout]

func (l *taskLayout) path(parts ...string) string {
	return filepath.Join(append([]string{l.dataDir}, parts...)...)
}

func uidName(uid uint32) string { return strconv.FormatUint(uint64(uid), 10) }

// scriptDir is where the custom-tool scripts of uid are written.
func (l *taskLayout) scriptDir(uid uint32) string { return l.path(execScriptDir, uidName(uid)) }

// scopePriv is the ExecPrivilege of a scope identity, its directories prepared.
func (l *taskLayout) scopePriv(base ExecPrivilege, id execid.Identity) (ExecPrivilege, error) {
	if err := l.prepareUID(id.UID); err != nil {
		return ExecPrivilege{}, err
	}
	return ExecPrivilege{Enabled: true, UID: id.UID, GID: id.GID, ScriptDir: l.scriptDir(id.UID)}, nil
}

// untaskedPriv is the untasked executor with its per-task-layout script directory.
func (l *taskLayout) untaskedPriv(base ExecPrivilege) (ExecPrivilege, error) {
	if err := l.prepareUID(base.UID); err != nil {
		return ExecPrivilege{}, err
	}
	p := base
	p.ScriptDir = l.scriptDir(base.UID)
	return p, nil
}

// prepareUID creates the temp, script and (for a task uid) home directory of uid.
func (l *taskLayout) prepareUID(uid uint32) error {
	if _, ok := l.prepared.Load(uid); ok {
		return nil
	}
	id := int(uid)
	name := uidName(uid)
	if err := makeChildDir(l.path(execTmpDir), name, id, id, ptPrivateMode); err != nil {
		return fmt.Errorf("prepare the temp directory of uid %d: %w", uid, err)
	}
	if err := makeChildDir(l.path(execScriptDir), name, 0, id, 0o750); err != nil {
		return fmt.Errorf("prepare the script directory of uid %d: %w", uid, err)
	}
	if l.rng.Contains(uid) {
		if err := makeChildDir(l.path(execHomesDir), name, id, id, ptPrivateMode); err != nil {
			return fmt.Errorf("prepare the home of uid %d: %w", uid, err)
		}
	}
	l.prepared.Store(uid, struct{}{})
	return nil
}

// makeChildDir creates parent/name (one component) owned by uid:gid with mode.
// The parent is opened without following a symlink and the child is created and
// changed relative to it, through its own descriptor.
func makeChildDir(parent, name string, uid, gid int, mode os.FileMode) error {
	pfd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(pfd)
	if err := unix.Mkdirat(pfd, name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	fd, err := unix.Openat(pfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Fchown(fd, uid, gid); err != nil {
		return err
	}
	return unix.Fchmod(fd, uint32(mode.Perm())|modeSpecialBits(mode))
}

func modeSpecialBits(mode os.FileMode) uint32 {
	var b uint32
	if mode&os.ModeSetgid != 0 {
		b |= unix.S_ISGID
	}
	if mode&os.ModeSticky != 0 {
		b |= unix.S_ISVTX
	}
	return b
}

// rootDirs are the parents the per-task layout keeps root:root 0711.
var rootDirs = [][]string{
	{"tasks"}, {"sessions"}, {"spill"}, {"spill", "tasks"}, {"spill", "sessions"},
	{sharedBrowserProfileDir}, {execHomesDir}, {execTmpDir}, {execScriptDir},
}

func (l *taskLayout) prepareRoots() error {
	if err := os.MkdirAll(l.dataDir, 0o755); err != nil {
		return err
	}
	if err := ensureTraversable(l.dataDir); err != nil {
		return err
	}
	for _, parts := range rootDirs {
		dir := l.path(parts...)
		if err := os.Mkdir(dir, ptParentMode); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := setDirOwner(dir, 0, ptParentMode); err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
	}
	return nil
}

// ensureTraversable makes sure a task uid can reach its directories below
// dataDir: every task uid is "other" to the root-owned tree, so dataDir and every
// directory a lookup of it crosses need the others' search bit (x). dataDir is
// ARTEX's own directory, so a missing bit is added there (search only, never
// read: 0700 becomes 0701), and logged. Every other directory is the
// operator's: a missing bit there is an error naming it, not a chmod. The
// crossed directories come from walking the path the way the kernel does
// (lookupDirs): through a chain of symlinks, the directories holding each link
// and those its target names are all crossed. Without this, a data directory
// created 0700 (a host bind mount made under umask 077) fails the per-task
// self-test at every start.
func ensureTraversable(dataDir string) error {
	crossed, real, err := lookupDirs(dataDir)
	if err != nil {
		return err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("the data directory %s is not a directory", real)
	}
	if mode := fi.Mode().Perm(); mode&0o001 == 0 {
		if err := os.Chmod(real, fi.Mode()|0o001); err != nil {
			return fmt.Errorf("the data directory %s (mode %#o) must be searchable by task uids (o+x): %w", real, mode, err)
		}
		log.Printf("[isolation] data directory %s: added the others' search bit (mode %#o to %#o) so task uids can reach their directories", real, mode, mode|0o001)
	}
	for _, dir := range crossed {
		if dir == real {
			continue
		}
		fi, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if mode := fi.Mode().Perm(); mode&0o001 == 0 {
			return fmt.Errorf("the per-task layout needs every directory on the way to the data directory to be searchable by task uids (o+x): %s has mode %#o", dir, mode)
		}
	}
	return nil
}

// maxLookupLinks bounds the symlinks one lookup follows (the kernel's limit is
// 40), so a loop is an error instead of a hang.
const maxLookupLinks = 40

// lookupDirs walks path one component at a time the way a lookup does, following
// every symlink, and returns each directory searched along the way (in order,
// without repeats) and the final resolved path. A component is looked up in the
// current directory, which needs the search bit; a symlink's target is spliced
// in front of the remaining components, from / when absolute, else from the
// directory holding the link.
func lookupDirs(path string) (crossed []string, final string, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, "", err
	}
	seen := map[string]bool{}
	cross := func(dir string) {
		if !seen[dir] {
			seen[dir] = true
			crossed = append(crossed, dir)
		}
	}
	pending := splitPath(abs)
	cur := "/"
	links := 0
	for len(pending) > 0 {
		c := pending[0]
		pending = pending[1:]
		if c == "" || c == "." {
			continue
		}
		cross(cur)
		if c == ".." {
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, c)
		fi, err := os.Lstat(next)
		if err != nil {
			return nil, "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		if links++; links > maxLookupLinks {
			return nil, "", fmt.Errorf("%s: too many levels of symbolic links", path)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return nil, "", err
		}
		if filepath.IsAbs(target) {
			cur = "/"
		}
		pending = append(splitPath(target), pending...)
	}
	return crossed, cur, nil
}

func splitPath(p string) []string {
	return strings.Split(filepath.ToSlash(p), "/")
}

// dirLevel is the group and mode of one directory level below the data directory.
type dirLevel struct {
	gid  int
	mode os.FileMode
}

// makeLevels creates base/parts[0]/.../parts[n-1], each level root-owned with
// the group and mode of levels[i]. A level is set before the next is touched.
func makeLevels(base string, parts []string, levels []dirLevel) error {
	if len(parts) != len(levels) {
		return errors.New("internal: directory levels do not match the path")
	}
	dir := base
	for i, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsRune(part, filepath.Separator) {
			return fmt.Errorf("invalid path component %q", part)
		}
		dir = filepath.Join(dir, part)
		if err := os.Mkdir(dir, levels[i].mode.Perm()); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := setDirOwner(dir, levels[i].gid, levels[i].mode); err != nil {
			return err
		}
	}
	return nil
}

func relParts(base, path string) ([]string, error) {
	rel, err := filepath.Rel(base, path)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("%s is not below %s", path, base)
	}
	return strings.Split(rel, string(filepath.Separator)), nil
}

// scopeGID returns the gid that owns scope's directories, allocating the scope's
// uid when it has none (a run directory is created when a run is admitted).
func (l *taskLayout) scopeGID(es agent.ExecScope) (int, error) {
	scope, err := targetScopeOf(es)
	if err != nil {
		return 0, err
	}
	id, ok, err := l.m.EnsureTaskIdentity(context.Background(), scope)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("%s has no executor identity", scopeLabel(scope))
	}
	if err := l.prepareUID(id.UID); err != nil {
		return 0, err
	}
	return int(id.GID), nil
}

// makeRunDir is the run-directory maker of the per-task layout.
func (l *taskLayout) makeRunDir(base, leaf string, es agent.ExecScope) error {
	parts, err := relParts(base, leaf)
	if err != nil {
		return err
	}
	gid, err := l.scopeGID(es)
	if err != nil {
		return err
	}
	switch {
	case es.TaskID > 0 && len(parts) == 3 && parts[0] == "tasks" && parts[1] == strconv.FormatInt(es.TaskID, 10) && agent.IsRunDirName(parts[2]):
		return makeLevels(base, parts, []dirLevel{{0, ptParentMode}, {gid, ptTaskDirMode}, {gid, ptRunDirMode}})
	case es.TaskID == 0 && len(parts) == 2 && parts[0] == "sessions" && parts[1] == es.SessionID:
		return makeLevels(base, parts, []dirLevel{{0, ptParentMode}, {gid, ptRunDirMode}})
	}
	return fmt.Errorf("%s is not a run directory of its scope", leaf)
}

// makeSpillDir is the spill-directory maker of the per-task layout.
func (l *taskLayout) makeSpillDir(base, dir string, es agent.ExecScope) error {
	parts, err := relParts(base, dir)
	if err != nil {
		return err
	}
	gid, err := l.scopeGID(es)
	if err != nil {
		return err
	}
	want := es.SessionID
	kind := "sessions"
	if es.TaskID > 0 {
		want, kind = strconv.FormatInt(es.TaskID, 10), "tasks"
	}
	if len(parts) != 3 || parts[0] != "spill" || parts[1] != kind || parts[2] != want {
		return fmt.Errorf("%s is not the spill directory of its scope", dir)
	}
	return makeLevels(base, parts, []dirLevel{{0, ptParentMode}, {0, ptParentMode}, {gid, ptSpillDirMode}})
}

// shareSpillFilesOwnGroup shares the spill files of dir with dir's own group, the
// scope's: only the server can change a spill directory, so its group is the one
// makeSpillDir gave it.
func shareSpillFilesOwnGroup(dir string) error {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	f.Close()
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return fmt.Errorf("%s is not a server-owned spill directory", dir)
	}
	return shareSpillFiles(dir, int(st.Gid))
}

// scopeDirs are the directories of a scope that hold its files.
type scopeDirs struct {
	task    string // tasks/<id> (task scopes)
	session string // sessions/conv-<id> (conversation scopes)
	spill   string
	profile string
}

func (l *taskLayout) dirsOf(scope pgdb.TargetScopeRef) scopeDirs {
	if scope.TaskID > 0 {
		id := strconv.FormatInt(scope.TaskID, 10)
		return scopeDirs{
			task:    l.path("tasks", id),
			spill:   agent.TaskSpillDir(l.dataDir, id),
			profile: l.path(sharedBrowserProfileDir, browserProfileScope(agent.RunInfo{TaskID: scope.TaskID})),
		}
	}
	sid := convSessionPrefix + strconv.FormatInt(scope.ConversationID, 10)
	return scopeDirs{
		session: l.path("sessions", sid),
		spill:   agent.SessionSpillDir(l.dataDir, sid),
		profile: l.path(sharedBrowserProfileDir, browserProfileScope(agent.RunInfo{SessionID: sid})),
	}
}

// adoptScope gives the scope's existing directories to id (design 5.3).
func (l *taskLayout) adoptScope(scope pgdb.TargetScopeRef, id execid.Identity) error {
	if err := l.prepareUID(id.UID); err != nil {
		return err
	}
	return l.ownScope(scope, int(id.UID), int(id.GID))
}

// disownScope makes the directories of a scope without a uid root-only (a closed
// task at the migration; it takes them over again with a uid when it runs).
func (l *taskLayout) disownScope(scope pgdb.TargetScopeRef) error {
	return l.ownScope(scope, 0, 0)
}

func (l *taskLayout) ownScope(scope pgdb.TargetScopeRef, uid, gid int) error {
	r := reowner{uid: uid, gid: gid, execOwner: l.execOwner}
	d := l.dirsOf(scope)
	if d.task != "" {
		if err := r.ownTaskDir(d.task); err != nil {
			return err
		}
	}
	if d.session != "" {
		if err := r.ownRunDir(d.session); err != nil {
			return err
		}
	}
	if err := ifExists(d.spill, func() error {
		if err := setDirOwner(d.spill, gid, ptSpillDirMode); err != nil {
			return err
		}
		return shareSpillFiles(d.spill, gid)
	}); err != nil {
		return err
	}
	return ifExists(d.profile, func() error { return r.reownPath(d.profile, ptPrivateMode) })
}

// execOwner reports whether owner is an executor identity: the untasked executor,
// a uid of the range, or (revert-layout, which has no range) a uid exec_identities
// ever handed out. Such an owner's files were readable by agent processes anyway.
func (l *taskLayout) execOwner(owner uint32) bool {
	if owner == 0 {
		return false
	}
	if owner == l.legacy.UID || l.rng.Contains(owner) {
		return true
	}
	_, ok := l.knownUIDs[owner]
	return ok
}

func ifExists(path string, fn func() error) error {
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := fn(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// reowner gives the files of one scope to uid:gid.
//
// A file with other hard links is not changed in place: the other names may lie in
// another task's directory or outside the data directory, and changing the shared
// inode would keep (or open) access across that boundary. When the file belongs to
// an executor identity (execOwner: its content was readable by agent processes
// already) the link is broken: the content is copied to a new inode next to it,
// owned by uid:gid, which then atomically replaces the name (breakLink). The other
// names keep the old inode, untouched. Anything else with other hard links (a file
// of root or of a foreign uid, whose content an agent may not have been able to
// read, or a hard-linked symlink, socket or fifo) fails the pass: it is reported,
// the layout is not recorded, and the operator removes the extra link.
type reowner struct {
	uid, gid  int
	execOwner func(uint32) bool
}

// ownTaskDir makes a task directory root:gid 0750, its run directories root:gid
// 2770, and everything below them, and its older entries (uploads/, files from
// before the run directories), uid:gid without "other" bits.
func (r reowner) ownTaskDir(dir string) error {
	return ifExists(dir, func() error {
		if err := setDirOwner(dir, r.gid, ptTaskDirMode); err != nil {
			return err
		}
		f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		entries, err := f.ReadDir(-1)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if agent.IsRunDirName(e.Name()) && e.IsDir() {
				err = r.ownRunDir(filepath.Join(dir, e.Name()))
			} else {
				err = r.reownAt(f, e.Name(), 0, true)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// ownRunDir makes a run directory root:gid 2770 and its contents uid:gid.
func (r reowner) ownRunDir(dir string) error {
	return ifExists(dir, func() error {
		if err := setDirOwner(dir, r.gid, ptRunDirMode); err != nil {
			return err
		}
		f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		return r.reownChildren(f)
	})
}

// reownPath makes path and what it holds uid:gid; topMode, when not zero, is the
// mode of path itself (see reownAt).
func (r reowner) reownPath(path string, topMode os.FileMode) error {
	parent, err := os.OpenFile(filepath.Dir(path), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer parent.Close()
	return r.reownAt(parent, filepath.Base(path), topMode, true)
}

// reownAt re-owns the entry name of the open directory dir and, for a directory,
// its children. Like shareOpenedExecEntry every entry is opened relative to its
// open parent without following a symlink, and changed through its descriptor, so
// an agent process renaming entries concurrently cannot redirect a chown outside
// the tree. mode, when not zero, is the entry's mode; otherwise it loses the
// "other" bits. A symlink is re-owned itself and not followed; so is an entry that
// cannot be opened (a socket) unless top is set.
func (r reowner) reownAt(dir *os.File, name string, mode os.FileMode, top bool) error {
	dfd := int(dir.Fd())
	fd, err := unix.Openat(dfd, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) && !top {
			return nil
		}
		if top && !errors.Is(err, unix.ELOOP) {
			return err
		}
		var st unix.Stat_t
		if serr := unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); serr != nil {
			if errors.Is(serr, unix.ENOENT) {
				return nil
			}
			return fmt.Errorf("%s: %w", name, serr)
		}
		if st.Nlink > 1 {
			return r.linkedError(filepath.Join(dir.Name(), name), st.Uid, uint64(st.Nlink), "it is not a regular file")
		}
		if cerr := unix.Fchownat(dfd, name, r.uid, r.gid, unix.AT_SYMLINK_NOFOLLOW); cerr != nil && !errors.Is(cerr, unix.ENOENT) {
			return fmt.Errorf("%s: %w", name, cerr)
		}
		return nil
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name))
	err = r.reownOpened(dir, name, f, mode)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil && !top {
		return fmt.Errorf("%s: %w", name, err)
	}
	return err
}

func (r reowner) reownOpened(dir *os.File, name string, f *os.File, mode os.FileMode) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("no owner information")
	}
	if mode == 0 {
		mode = info.Mode().Perm() &^ 0o007
		if info.IsDir() {
			mode |= os.ModeSetgid
		}
	}
	if !info.IsDir() && st.Nlink > 1 {
		if !info.Mode().IsRegular() {
			return r.linkedError(f.Name(), st.Uid, uint64(st.Nlink), "it is not a regular file")
		}
		if r.execOwner == nil || !r.execOwner(st.Uid) {
			return r.linkedError(f.Name(), st.Uid, uint64(st.Nlink), "its owner is not an executor identity, so its content may not be copied")
		}
		return r.breakLink(dir, name, f, mode)
	}
	if err := f.Chown(r.uid, r.gid); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if !info.IsDir() {
		return nil
	}
	return r.reownChildren(f)
}

func (r reowner) linkedError(path string, owner uint32, nlink uint64, why string) error {
	return fmt.Errorf("%s has %d hard links and %s: it cannot be given to uid %d without reaching the other names (find them with `find / -xdev -samefile %s`); remove the extra links and start again", path, nlink, why, r.uid, path)
}

// relinkTempPrefix names the copy breakLink makes before it replaces the original.
const relinkTempPrefix = ".artex-relink-"

// breakLink replaces the name of the hard-linked regular file src (open, the entry
// name of dir) by a copy of its content in a new inode, owned by uid:gid with
// mode. The copy is created next to it (same file system) without following a
// symlink, filled, given its owner and mode and synced before renameat replaces the
// name in one step, so the name always refers to either the old inode or the
// complete copy. A crash before the rename leaves only the temporary copy, which
// the next pass removes (reownChildren); the name still has other links and is
// copied again.
func (r reowner) breakLink(dir *os.File, name string, src *os.File, mode os.FileMode) error {
	var before unix.Stat_t
	if err := unix.Fstat(int(src.Fd()), &before); err != nil {
		return err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := relinkTempPrefix + hex.EncodeToString(rnd[:])
	dfd := int(dir.Fd())
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("copy to break its hard links: %w", err)
	}
	dst := os.NewFile(uintptr(fd), tmp)
	renamed := false
	defer func() {
		dst.Close()
		if !renamed {
			_ = unix.Unlinkat(dfd, tmp, 0)
		}
	}()
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		return fmt.Errorf("copy to break its hard links: %w", err)
	}
	if err := dst.Chown(r.uid, r.gid); err != nil {
		return err
	}
	if err := dst.Chmod(mode); err != nil {
		return err
	}
	if err := dst.Sync(); err != nil {
		return err
	}
	// The name must still be the inode that was copied.
	var now unix.Stat_t
	if err := unix.Fstatat(dfd, name, &now, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if now.Dev != before.Dev || now.Ino != before.Ino {
		return errors.New("the entry changed while its hard links were broken")
	}
	if err := unix.Renameat(dfd, tmp, dfd, name); err != nil {
		return fmt.Errorf("replace by the copy: %w", err)
	}
	renamed = true
	log.Printf("[isolation] %s had %d hard links: replaced by a copy owned by uid %d; the other names keep the old file", src.Name(), before.Nlink, r.uid)
	return nil
}

// removeRelinkLeftover removes a temporary copy that breakLink left behind (a
// crash before its rename): a regular file with that prefix and a single link.
// Anything else with the name is left to be re-owned like any other entry.
func removeRelinkLeftover(dir *os.File, name string) (bool, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return true, nil
		}
		return false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		return false, nil
	}
	if err := unix.Unlinkat(int(dir.Fd()), name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return false, err
	}
	return true, nil
}

func (r reowner) reownChildren(dir *os.File) error {
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, relinkTempPrefix) && entry.Type().IsRegular() {
			removed, err := removeRelinkLeftover(dir, name)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if removed {
				continue
			}
		}
		if err := r.reownAt(dir, name, 0, false); err != nil {
			return err
		}
	}
	return nil
}

// openTask reports whether a task may run again soon and so gets its uid at the
// migration: running, paused or queued. Other tasks get theirs when they run.
func openTask(t *pgdb.Task) bool {
	return t.Status == "running" || t.Paused || t.Queued
}

// apply brings the data directory to the per-task layout: the root-owned parents,
// every scope with an active uid owned by it (allocating one for each open task
// that has none), every other task and conversation directory root-only, and the
// untasked executor's directories. Every step sets an absolute owner and mode, so
// running it again (after a crash midway, or at every start) converges on the same
// state: the migration is this pass followed by persisting exec_layout = per-task.
func (l *taskLayout) apply(ctx context.Context) error {
	if err := l.prepareRoots(); err != nil {
		return fmt.Errorf("prepare the per-task layout roots: %w", err)
	}
	if err := l.prepareUID(l.legacy.UID); err != nil {
		return err
	}
	pg := l.m.pg
	owner := map[pgdb.TargetScopeRef]execid.Identity{}
	rows, err := pg.ExecIdentities(ctx)
	if err != nil {
		return fmt.Errorf("read exec identities: %w", err)
	}
	// A scope whose uid is draining or quarantined gets no uid here (the
	// allocation refuses it) and its directories become root-only, as the end
	// of its release leaves them; the release is retried after the layout.
	held := map[pgdb.TargetScopeRef]bool{}
	for _, r := range rows {
		switch r.State {
		case pgdb.ExecIdentityActive:
			owner[r.Scope()] = execid.IdentityFor(r.UID)
		case pgdb.ExecIdentityDraining, pgdb.ExecIdentityQuarantined:
			held[r.Scope()] = true
		}
	}
	tasks, err := pg.ListTasks()
	if err != nil {
		return fmt.Errorf("list tasks: %w", err)
	}
	for _, t := range tasks {
		scope := pgdb.TargetScopeRef{TaskID: t.ID}
		if _, ok := owner[scope]; ok || held[scope] || !openTask(t) {
			continue
		}
		id, ok, err := l.m.EnsureTaskIdentity(ctx, scope)
		if err != nil {
			return err
		}
		if ok {
			owner[scope] = id
		}
	}
	scopes, err := l.scopesOnDisk()
	if err != nil {
		return err
	}
	for scope := range owner {
		scopes[scope] = true
	}
	for scope := range scopes {
		var err error
		if id, ok := owner[scope]; ok {
			err = l.adoptScope(scope, id)
		} else {
			err = l.disownScope(scope)
		}
		if err == nil && layoutApplyStep != nil {
			err = layoutApplyStep(scope)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", scopeLabel(scope), err)
		}
	}
	return nil
}

// layoutApplyStep, when set, runs after each scope apply converts; an error stops
// the pass there (tests simulate a crash midway with it).
var layoutApplyStep func(pgdb.TargetScopeRef) error

// scopesOnDisk lists the scopes that have a task, session, spill or browser
// profile directory. Names that belong to no scope are left alone.
func (l *taskLayout) scopesOnDisk() (map[pgdb.TargetScopeRef]bool, error) {
	out := map[pgdb.TargetScopeRef]bool{}
	addTask := func(name string) {
		if id, err := strconv.ParseInt(name, 10, 64); err == nil && id > 0 && strconv.FormatInt(id, 10) == name {
			out[pgdb.TargetScopeRef{TaskID: id}] = true
		}
	}
	addSession := func(name string) {
		if s, err := targetScopeOf(agent.ExecScope{SessionID: name}); err == nil {
			out[s] = true
		}
	}
	for _, d := range []struct {
		dir string
		add func(string)
	}{
		{l.path("tasks"), addTask},
		{l.path("spill", "tasks"), addTask},
		{l.path("sessions"), addSession},
		{l.path("spill", "sessions"), addSession},
		{l.path(sharedBrowserProfileDir), func(name string) {
			if rest, ok := strings.CutPrefix(name, "task-"); ok {
				addTask(rest)
			} else if rest, ok := strings.CutPrefix(name, "session-"); ok {
				addSession(rest)
			}
		}},
	} {
		entries, err := os.ReadDir(d.dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() {
				d.add(e.Name())
			}
		}
	}
	return out, nil
}

// ApplyTaskLayout applies the run-directory layout the start-up resolved
// (ResolveTaskIsolation) before any agent process starts: the shared layout as
// before, or the per-task layout, migrating to it first when the stored layout is
// still shared. The migration persists exec_layout = per-task only once every
// directory is converted, so a crash midway leaves the shared layout recorded and
// the next start with audit or on runs the (idempotent) pass again. With the
// per-task layout it also sets the shim policy, removes the process-wide executor
// identity (each scope's Bash gets its own through BashEnv), installs the
// per-scope makers and file tool identities.
func ApplyTaskLayout(ctx context.Context, m *Manager, priv ExecPrivilege, dataDir string) error {
	iso := m.TaskIsolation()
	if !priv.Enabled || iso.Layout != execid.LayoutPerTask || !iso.Identities {
		return applySharedLayout(priv, dataDir)
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	l := &taskLayout{dataDir: abs, legacy: priv, rng: iso.Range, m: m}
	if err := l.apply(ctx); err != nil {
		return fmt.Errorf("apply the per-task layout: %w", err)
	}
	if iso.Migrate {
		if err := m.pg.SetExecLayout(execid.LayoutPerTask, execid.KnownLayoutVersion); err != nil {
			return fmt.Errorf("record the per-task layout: %w", err)
		}
		log.Printf("[isolation] the run directories moved to the per-task layout (version %d)", execid.KnownLayoutVersion)
	}
	if err := l.install(); err != nil {
		return err
	}
	m.identities.layout = l
	return nil
}

// install sets the process-wide state of the per-task layout.
func (l *taskLayout) install() error {
	for k, v := range map[string]string{
		envExecLayout:   string(execid.LayoutPerTask),
		envExecUIDRange: l.rng.String(),
		envExecLegacy:   execIDString(l.legacy.UID) + ":" + execIDString(l.legacy.GID),
		envExecHomes:    l.path(execHomesDir),
		envExecTmps:     l.path(execTmpDir),
	} {
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	// A Bash started without its scope's identity must fail in the shim instead
	// of running as the untasked executor.
	for _, k := range []string{envExecUID, envExecGID} {
		if err := os.Unsetenv(k); err != nil {
			return err
		}
	}
	agent.SetRunDirMaker(l.makeRunDir)
	agent.SetSpillDirMaker(l.makeSpillDir, shareSpillFilesOwnGroup)
	agent.SetScopeIdentityResolver(l.resolve)
	activeTaskLayout.Store(l)
	// The server umask stays 002 (deviation from design 5.3, recorded there):
	// another task's uid is kept out by the root:T 0750 / 0711 parents, not by
	// file modes, and a server-wide 007 would hide what agents must read and the
	// server writes at run time (skills created by create_skill, a regenerated
	// capture CA certificate). Agent processes get umask 007 from the shims.
	log.Printf("[isolation] per-task layout: every task and conversation runs as its own uid in %s", l.rng)
	return nil
}

// resolve is the agent's per-scope identity resolver. It never allocates: the
// scope got its uid when its run was admitted.
func (l *taskLayout) resolve(es agent.ExecScope) (agent.ScopeIdentity, error) {
	scope, err := targetScopeOf(es)
	if err != nil {
		return agent.ScopeIdentity{}, err
	}
	id, ok := l.m.TaskIdentity(scope)
	if !ok {
		return agent.ScopeIdentity{}, fmt.Errorf("%s has no executor identity", scopeLabel(scope))
	}
	if err := l.prepareUID(id.UID); err != nil {
		return agent.ScopeIdentity{}, err
	}
	return agent.ScopeIdentity{UID: id.UID, GID: id.GID, Env: []string{
		envExecUID + "=" + execIDString(id.UID), envExecGID + "=" + execIDString(id.GID),
	}}, nil
}

// uninstallTaskLayout undoes install (tests).
func uninstallTaskLayout() {
	agent.SetRunDirMaker(nil)
	agent.SetSpillDirMaker(nil, nil)
	agent.SetScopeIdentityResolver(nil)
	activeTaskLayout.Store(nil)
	for _, k := range []string{envExecLayout, envExecUIDRange, envExecHomes, envExecTmps} {
		os.Unsetenv(k)
	}
}

// execReapArg is the argv marker of the reap shim: artex __artex-exec-reap <uid>.
const execReapArg = "__artex-exec-reap"

// reapAttempts bounds the reap: each attempt kills every process of the uid until
// none is left to signal, then the kernel is checked.
const reapAttempts = 10

// reapExecUID kills every process of uid and checks that none is left (design
// 5.1, release step 2). The kill runs in a child that has dropped to uid, so
// kill(-1) reaches exactly that uid's processes, forks included.
func reapExecUID(uid uint32) error {
	if uid == 0 {
		return errors.New("refusing to reap uid 0")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	var left []int
	for attempt := 0; attempt < reapAttempts; attempt++ {
		c := exec.Command(self, execReapArg, uidName(uid))
		c.Env = []string{}
		if out, err := c.CombinedOutput(); err != nil {
			return fmt.Errorf("reap uid %d: %v: %s", uid, err, strings.TrimSpace(string(out)))
		}
		if left, err = processesOfUID(uid); err != nil {
			return fmt.Errorf("verify the reap of uid %d: %w", uid, err)
		}
		if len(left) == 0 {
			return nil
		}
		time.Sleep(time.Duration(attempt+1) * 20 * time.Millisecond)
	}
	return fmt.Errorf("uid %d still has processes after the reap: %v", uid, left)
}

// runReapShim is the reap child: it drops to uid for good and sends SIGKILL to
// every process it may signal (its own uid's) until there is none.
func runReapShim(args []string) {
	runtime.LockOSThread()
	if len(args) != 1 {
		shimFail(errors.New("reap shim needs <uid>"))
	}
	uid, err := strconv.Atoi(args[0])
	if err != nil || uid <= 0 {
		shimFail(errors.New("reap shim: malformed uid"))
	}
	if err := setNoNewPrivsFn(); err != nil {
		shimFail(err)
	}
	if err := dropTo(uid, uid); err != nil {
		shimFail(err)
	}
	if os.Geteuid() == 0 || os.Getuid() != uid {
		shimFail(errors.New("reap shim: the drop did not take effect"))
	}
	// kill(-1) also "reaches" zombies, which no signal removes: once only
	// zombies are left (their parents have not waited yet), the uid runs nothing.
	self := os.Getpid()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(-1, syscall.SIGKILL); errors.Is(err, syscall.ESRCH) {
			os.Exit(0)
		}
		live, err := processesOfUID(uint32(uid))
		if err != nil {
			// The dropped uid may not read every status (hidepid): leave the
			// verdict to the server, which checks /proc as root after this exit
			// and runs the reap again while a process is left.
			os.Exit(0)
		}
		if len(live) == 0 || (len(live) == 1 && live[0] == self) {
			os.Exit(0)
		}
		time.Sleep(time.Millisecond)
	}
	shimFail(fmt.Errorf("uid %d keeps creating processes", uid))
}

// procReader reads the process table for the reap verification; tests inject a
// fake one.
type procReader interface {
	// Names lists the entries of /proc.
	Names() ([]string, error)
	// Status returns the whole of /proc/<pid>/status.
	Status(pid string) ([]byte, error)
}

type osProc struct{}

func (osProc) Names() ([]string, error) {
	f, err := os.Open("/proc")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

func (osProc) Status(pid string) ([]byte, error) {
	return os.ReadFile(filepath.Join("/proc", pid, "status"))
}

var procFS procReader = osProc{}

// processesOfUID lists the live processes whose real, effective or saved uid is
// uid. Zombies are not counted: they run nothing and hold no resource but their
// pid until their parent reaps them.
//
// It fails closed: only a process that is gone (ENOENT, ESRCH: it exited between
// the listing and the read) is skipped. Any other error (a permission error, an
// I/O error) and a status without its Pid, State or full Uid line, or whose Pid is
// not the directory's, is an error, so the reap counts as not verified and the uid
// is not released.
func processesOfUID(uid uint32) ([]int, error) {
	names, err := procFS.Names()
	if err != nil {
		return nil, fmt.Errorf("no /proc to verify against: %w", err)
	}
	var out []int
	for _, name := range names {
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 || strconv.Itoa(pid) != name {
			continue
		}
		data, err := procFS.Status(name)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH) {
			continue // gone meanwhile
		}
		if err != nil {
			return nil, fmt.Errorf("read the status of pid %d: %w", pid, err)
		}
		match, err := procStatusUID(data, pid, uid)
		if err != nil {
			return nil, fmt.Errorf("status of pid %d: %w", pid, err)
		}
		if match {
			out = append(out, pid)
		}
	}
	return out, nil
}

// livePolicedUIDs lists the uids for which policed is true that run a live
// process (as real, effective or saved uid), whether or not they are active
// in the database: a process of a released uid can outlive its release (a
// server crash) and must be reaped when the firewall fails closed.
//
// It reads as much as it can: an error (a listing cut short, an unreadable
// or malformed status) is collected and returned with every uid found, so
// one bad pid does not hide the others from the reap; only a process that
// exited meanwhile is not an error. With an error the list may be
// incomplete.
func livePolicedUIDs(policed func(uint32) bool) ([]uint32, error) {
	var errs []error
	names, err := procFS.Names()
	if err != nil {
		// Readdirnames returns what it read before the error: keep it.
		errs = append(errs, fmt.Errorf("list /proc: %w", err))
	}
	seen := map[uint32]bool{}
	var out []uint32
	for _, name := range names {
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 || strconv.Itoa(pid) != name {
			continue
		}
		data, err := procFS.Status(name)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH) {
			continue // gone meanwhile
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("read the status of pid %d: %w", pid, err))
			continue
		}
		ids, live, err := procStatusIDs(data, pid)
		if err != nil {
			errs = append(errs, fmt.Errorf("status of pid %d: %w", pid, err))
			continue
		}
		if !live {
			continue
		}
		for _, id := range ids {
			if policed(id) && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, errors.Join(errs...)
}

// procStatusUID reports whether the /proc/<pid>/status content data is a live
// process with uid as its real, effective or saved uid. data must carry the
// process's Pid, its State and its four Uid fields.
func procStatusUID(data []byte, pid int, uid uint32) (bool, error) {
	ids, live, err := procStatusIDs(data, pid)
	if err != nil || !live {
		return false, err
	}
	for _, id := range ids {
		if id == uid {
			return true, nil
		}
	}
	return false, nil
}

// procStatusIDs reads the real, effective and saved uid of the
// /proc/<pid>/status content data, and whether the process is live (not a
// zombie). data must carry the process's Pid, its State and its four Uid
// fields.
func procStatusIDs(data []byte, pid int) ([3]uint32, bool, error) {
	var out [3]uint32
	var ids []string
	state, gotPid := "", ""
	seenState, seenUID := false, false
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "State:"); ok {
			state, seenState = strings.TrimSpace(v), true
		} else if v, ok := strings.CutPrefix(line, "Uid:"); ok {
			ids, seenUID = strings.Fields(v), true
		} else if v, ok := strings.CutPrefix(line, "Pid:"); ok {
			gotPid = strings.TrimSpace(v)
		}
	}
	if gotPid != strconv.Itoa(pid) {
		return out, false, fmt.Errorf("Pid line %q does not match", gotPid)
	}
	if !seenState || state == "" {
		return out, false, errors.New("no State line")
	}
	if !seenUID || len(ids) != 4 {
		return out, false, fmt.Errorf("malformed Uid line %q", strings.Join(ids, " "))
	}
	for i, id := range ids {
		v, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return out, false, fmt.Errorf("malformed Uid line %q", strings.Join(ids, " "))
		}
		if i < 3 {
			out[i] = uint32(v)
		}
	}
	if strings.HasPrefix(state, "Z") || strings.HasPrefix(state, "X") {
		return out, false, nil
	}
	return out, true, nil
}

// refuseUnfinishedReleases fails revert-layout while any uid is draining or
// quarantined, listing them: the rollback would leave their releases unfinished
// with no per-task server to finish them.
func refuseUnfinishedReleases(rows []pgdb.ExecIdentity) error {
	var list []string
	for _, r := range rows {
		if r.State != pgdb.ExecIdentityDraining && r.State != pgdb.ExecIdentityQuarantined {
			continue
		}
		item := fmt.Sprintf("uid %d of %s (%s", r.UID, scopeLabel(pgdb.TargetScopeRef{TaskID: r.TaskID, ConversationID: r.ConversationID}), r.State)
		if r.Reason != "" {
			item += ": " + r.Reason
		}
		list = append(list, item+")")
	}
	if len(list) == 0 {
		return nil
	}
	return fmt.Errorf("revert-layout: %d executor uid release(s) are unfinished: %s. Finish them first with the per-task layout: start the server (its start-up retries every quarantined uid), fix each cause and retry it with POST /api/isolation/identities/<uid>/retry until GET /api/isolation/identities shows none draining or quarantined, then stop every server and run revert-layout again", len(list), strings.Join(list, "; "))
}

// RevertTaskLayout is `artex isolation revert-layout` (design 5.11): from the
// per-task layout back to the shared one, for a rollback or before a downgrade to
// a binary that does not know exec_layout. It refuses unless the flag is off and
// no task is running (execid.CheckRevertLayout), and while any uid is draining or
// quarantined: such a release is unfinished (its processes, IPC objects or files
// may still be there), and only a server with the per-task layout can finish it
// (its start-up retries them, or POST /api/isolation/identities/<uid>/retry). It
// then reaps every active task uid, gives every scope's directories to the untasked executor in the shared
// layout (shareRunDirs), removes the per-uid homes, temp and script directories,
// records exec_layout = shared, and marks every active uid released. Each step is
// idempotent and the layout is recorded only after the files are converted, so an
// interrupted run is simply run again.
//
// It holds the instance lock exclusively for its whole run, so it refuses to run
// while a server holds the lock (every server does for its lifetime: shared
// with the shared layout and isolation off, exclusively otherwise).
//
// Deviation from the design, recorded there: the exec_identities rows are marked
// released instead of deleted, so the uids keep the no-reuse guarantee of 5.1.
func RevertTaskLayout(ctx context.Context, pg *pgdb.DB, mode execid.Mode, priv ExecPrivilege, dataDir string) error {
	if !priv.Enabled {
		return errors.New("revert-layout needs the executor privilege drop (run it as root, with the server's -exec-uid and -exec-gid)")
	}
	// No server may run meanwhile: one could allocate uids, start agents or
	// re-own directories while the layout changes under it (design 5.11).
	lock, err := pg.TakeRevertLock(ctx)
	if errors.Is(err, pgdb.ErrInstanceLockBusy) {
		return errors.New("revert-layout: a server is running against this database (it holds the instance lock), or another revert-layout is; stop every server first")
	}
	if err != nil {
		return err
	}
	defer func() {
		if err := lock.Release(); err != nil {
			log.Printf("[isolation] revert-layout: %v", err)
		}
	}()
	stored, err := pg.ExecLayout()
	if err != nil {
		return err
	}
	tasks, err := pg.ListTasks()
	if err != nil {
		return err
	}
	running := 0
	for _, t := range tasks {
		if t.Status == "running" && !t.Paused {
			running++
		}
	}
	if err := execid.CheckRevertLayout(stored, mode, running); err != nil {
		return err
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	rows, err := pg.ExecIdentities(ctx)
	if err != nil {
		return err
	}
	if err := refuseUnfinishedReleases(rows); err != nil {
		return err
	}
	for _, r := range rows {
		if r.State == pgdb.ExecIdentityActive {
			if err := reapExecUID(r.UID); err != nil {
				return err
			}
		}
	}
	l := &taskLayout{dataDir: abs, legacy: priv, knownUIDs: map[uint32]struct{}{}}
	for _, r := range rows {
		l.knownUIDs[r.UID] = struct{}{}
	}
	scopes, err := l.scopesOnDisk()
	if err != nil {
		return err
	}
	for scope := range scopes {
		if err := l.ownScope(scope, int(priv.UID), int(priv.GID)); err != nil {
			return fmt.Errorf("%s: %w", scopeLabel(scope), err)
		}
	}
	if err := shareRunDirs(abs, int(priv.GID)); err != nil {
		return err
	}
	for _, parts := range [][]string{{"spill"}, {"spill", "tasks"}, {"spill", "sessions"}, {sharedBrowserProfileDir}} {
		dir := l.path(parts...)
		if err := ifExists(dir, func() error { return setDirOwner(dir, 0, 0o755) }); err != nil {
			return err
		}
	}
	for _, dir := range []string{l.path(execHomesDir), l.path(execTmpDir)} {
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	if entries, err := os.ReadDir(l.path(execScriptDir)); err == nil {
		for _, e := range entries {
			if _, err := strconv.ParseUint(e.Name(), 10, 32); err == nil && e.IsDir() {
				if err := os.RemoveAll(l.path(execScriptDir, e.Name())); err != nil {
					return err
				}
			}
		}
	}
	if _, err := prepareExecScriptDir(priv, abs); err != nil {
		return err
	}
	if err := pg.SetExecLayout(execid.LayoutShared, execid.KnownLayoutVersion); err != nil {
		return err
	}
	epoch, err := execid.CurrentEpoch()
	if err != nil {
		return err
	}
	released, err := pg.ReleaseAllExecIdentities(ctx, string(epoch))
	if err != nil {
		return err
	}
	log.Printf("[isolation] revert-layout: the run directories are back in the shared layout; %d executor uid(s) released", len(released))
	return nil
}
