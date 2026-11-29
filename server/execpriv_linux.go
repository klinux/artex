//go:build linux

package server

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// prSetNoNewPrivs is PR_SET_NO_NEW_PRIVS from linux/prctl.h. With the flag set, execve
// cannot grant privileges (setuid bits, file capabilities), so a process that dropped
// to the executor identity cannot regain root through a setuid binary.
const prSetNoNewPrivs = 38

// setNoNewPrivileges sets PR_SET_NO_NEW_PRIVS on the calling thread. The flag is per
// thread and is inherited by what that thread forks or execs.
func setNoNewPrivileges() error {
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("no_new_privs: prctl(PR_SET_NO_NEW_PRIVS): %w", errno)
	}
	return nil
}

// setNoNewPrivsFn is the step the executor shims run before they drop identity. A
// variable so a test can make it fail.
var setNoNewPrivsFn = setNoNewPrivileges

// dropBoundingCaps removes the capabilities an agent must never regain from the
// bounding set: NET_ADMIN (flush the firewall), NET_RAW (packet sockets bypass
// it) and SYS_ADMIN. Defence in depth (design 5.9): setuid to a non-zero uid
// already clears every capability and no_new_privs keeps file capabilities from
// granting them again, so a kernel or runtime that refuses the drop (no
// CAP_SETPCAP) does not stop the shim.
func dropBoundingCaps() {
	for _, c := range []uintptr{unix.CAP_NET_ADMIN, unix.CAP_NET_RAW, unix.CAP_SYS_ADMIN} {
		_ = unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0)
	}
}
