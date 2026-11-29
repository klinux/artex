//go:build linux

package execid

import (
	"fmt"
	"os"
	"strings"
)

// currentEpoch reads /proc: "ipc:[<inode>]" of the IPC namespace, the boot id,
// and field 22 (starttime, clock ticks since boot) of PID 1. A namespace inode
// can be recycled after the namespace dies; together with the boot id and
// PID 1's start time it names one container lifetime.
func currentEpoch() (Epoch, error) {
	ipc, err := os.Readlink("/proc/self/ns/ipc")
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNoEpoch, err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNoEpoch, err)
	}
	stat, err := os.ReadFile("/proc/1/stat")
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNoEpoch, err)
	}
	start, err := procStartTime(string(stat))
	if err != nil {
		return "", fmt.Errorf("%w: /proc/1/stat: %v", ErrNoEpoch, err)
	}
	return makeEpoch(ipc, string(boot), start)
}

// makeEpoch builds the epoch string from its parts.
func makeEpoch(ipcLink, bootID, pid1Start string) (Epoch, error) {
	ino := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(ipcLink), "ipc:["), "]")
	boot := strings.TrimSpace(bootID)
	if ino == "" || boot == "" || pid1Start == "" || strings.ContainsAny(ino+boot+pid1Start, " /") {
		return "", fmt.Errorf("%w: unexpected values %q %q %q", ErrNoEpoch, ipcLink, bootID, pid1Start)
	}
	return Epoch("ipc" + ino + "/" + boot + "/" + pid1Start), nil
}

// procStartTime returns field 22 of a /proc/<pid>/stat line. The comm field
// (2) is in parentheses and may contain spaces, so fields are counted after the
// last ')'.
func procStartTime(stat string) (string, error) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return "", fmt.Errorf("no comm field")
	}
	f := strings.Fields(stat[i+1:])
	// f[0] is field 3 (state); field 22 is f[19].
	if len(f) < 20 {
		return "", fmt.Errorf("short stat line")
	}
	return f[19], nil
}
