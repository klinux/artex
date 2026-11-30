//go:build unix

package server

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"testing"
)

// fakeProc is a /proc with injected contents and errors.
type fakeProc struct {
	namesErr error
	names    []string
	status   map[string]string
	errs     map[string]error
}

func (p fakeProc) Names() ([]string, error) { return p.names, p.namesErr }

func (p fakeProc) Status(pid string) ([]byte, error) {
	if err := p.errs[pid]; err != nil {
		return nil, err
	}
	s, ok := p.status[pid]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return []byte(s), nil
}

func withProc(t *testing.T, p procReader) {
	t.Helper()
	old := procFS
	procFS = p
	t.Cleanup(func() { procFS = old })
}

func status(pid int, state, uids string) string {
	return fmt.Sprintf("Name:\tsh\nUmask:\t0007\nState:\t%s\nTgid:\t%d\nNgid:\t0\nPid:\t%d\nPPid:\t1\nTracerPid:\t0\nUid:\t%s\nGid:\t24001\t24001\t24001\t24001\n", state, pid, pid, uids)
}

func TestProcessesOfUIDCountsLiveProcessesOnly(t *testing.T) {
	withProc(t, fakeProc{
		names: []string{"self", "1", "10", "11", "12", "13", "14", "sys", "007"},
		status: map[string]string{
			"1":  status(1, "S (sleeping)", "0\t0\t0\t0"),
			"10": status(10, "R (running)", "24001\t24001\t24001\t24001"),
			"11": status(11, "Z (zombie)", "24001\t24001\t24001\t24001"),
			"12": status(12, "S (sleeping)", "0\t0\t24001\t0"), // saved uid
			"13": status(13, "S (sleeping)", "0\t0\t0\t24001"), // fs uid only
		},
		errs: map[string]error{"14": syscall.ESRCH},
	})
	got, err := processesOfUID(24001)
	if err != nil || fmt.Sprint(got) != "[10 12]" {
		t.Fatalf("processesOfUID = %v, %v; want [10 12]", got, err)
	}
}

// TestProcessesOfUIDFailsClosed: only a process that is gone may be skipped;
// every other error and a status missing what the check needs makes the reap
// unverified.
func TestProcessesOfUIDFailsClosed(t *testing.T) {
	good := status(20, "S (sleeping)", "0\t0\t0\t0")
	for name, c := range map[string]struct {
		p    fakeProc
		want string
	}{
		"listing fails":     {fakeProc{namesErr: syscall.EACCES}, "no /proc"},
		"permission denied": {fakeProc{names: []string{"20"}, errs: map[string]error{"20": &fs.PathError{Op: "open", Path: "/proc/20/status", Err: syscall.EACCES}}}, "permission denied"},
		"I/O error":         {fakeProc{names: []string{"20"}, errs: map[string]error{"20": syscall.EIO}}, "input/output error"},
		"partial read":      {fakeProc{names: []string{"20"}, status: map[string]string{"20": good[:strings.Index(good, "Uid:")+6]}}, "Uid line"},
		"no Uid line":       {fakeProc{names: []string{"20"}, status: map[string]string{"20": strings.Replace(good, "Uid:", "Xid:", 1)}}, "Uid line"},
		"short Uid line":    {fakeProc{names: []string{"20"}, status: map[string]string{"20": status(20, "S", "0\t0")}}, "Uid line"},
		"non-numeric Uid":   {fakeProc{names: []string{"20"}, status: map[string]string{"20": status(20, "S", "0\tx\t0\t0")}}, "Uid line"},
		"no Pid line":       {fakeProc{names: []string{"20"}, status: map[string]string{"20": strings.Replace(good, "\nPid:", "\nXid:", 1)}}, "Pid line"},
		"Pid mismatch":      {fakeProc{names: []string{"21"}, status: map[string]string{"21": good}}, "Pid line"},
		"no State line":     {fakeProc{names: []string{"20"}, status: map[string]string{"20": strings.Replace(good, "State:", "Stat:", 1)}}, "State"},
		"empty status":      {fakeProc{names: []string{"20"}, status: map[string]string{"20": ""}}, "Pid line"},
	} {
		t.Run(name, func(t *testing.T) {
			withProc(t, c.p)
			got, err := processesOfUID(24001)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("processesOfUID = %v, %v; want an error with %q", got, err, c.want)
			}
		})
	}
	// Gone meanwhile (ENOENT as the os returns it, or ESRCH) is not an error.
	for _, gone := range []error{&fs.PathError{Op: "open", Path: "/proc/20/status", Err: syscall.ENOENT}, syscall.ESRCH, errors.Join(syscall.ESRCH)} {
		withProc(t, fakeProc{names: []string{"20"}, errs: map[string]error{"20": gone}})
		if got, err := processesOfUID(24001); err != nil || len(got) != 0 {
			t.Fatalf("gone process (%v): %v %v", gone, got, err)
		}
	}
}

// TestLivePolicedUIDs: every policed uid with a live process (real,
// effective or saved uid), once each; zombies, other uids and processes gone
// meanwhile are skipped; any other error fails closed.
func TestLivePolicedUIDs(t *testing.T) {
	withProc(t, fakeProc{
		names: []string{"self", "1", "10", "11", "12", "13", "14", "15"},
		status: map[string]string{
			"1":  status(1, "S (sleeping)", "0\t0\t0\t0"),
			"10": status(10, "S (sleeping)", "20004\t20004\t20004\t20004"),
			"11": status(11, "Z (zombie)", "20005\t20005\t20005\t20005"),
			"12": status(12, "S (sleeping)", "0\t0\t20006\t0"), // saved uid
			"13": status(13, "S (sleeping)", "20004\t20004\t20004\t20004"),
			"15": status(15, "S (sleeping)", "1000\t1000\t1000\t1000"),
		},
		errs: map[string]error{"14": syscall.ESRCH},
	})
	policed := func(uid uint32) bool { return uid >= 20000 && uid <= 29999 }
	got, err := livePolicedUIDs(policed)
	if err != nil || fmt.Sprint(got) != "[20004 20006]" {
		t.Fatalf("livePolicedUIDs = %v, %v; want [20004 20006]", got, err)
	}
	// An unreadable or malformed status is an error, but the uids found
	// before and after it are still returned.
	withProc(t, fakeProc{
		names: []string{"10", "20", "21", "30"},
		status: map[string]string{
			"10": status(10, "S (sleeping)", "20004\t20004\t20004\t20004"),
			"21": status(21, "S", "0\t0"), // malformed Uid line
			"30": status(30, "S (sleeping)", "20008\t20008\t20008\t20008"),
		},
		errs: map[string]error{"20": syscall.EIO},
	})
	got, err = livePolicedUIDs(policed)
	if err == nil || !errors.Is(err, syscall.EIO) || !strings.Contains(err.Error(), "pid 21") {
		t.Fatalf("errors must be reported: %v", err)
	}
	if fmt.Sprint(got) != "[20004 20008]" {
		t.Fatalf("partial list: %v, want [20004 20008]", got)
	}
	// A listing cut short keeps what was read.
	withProc(t, fakeProc{
		names:    []string{"10"},
		namesErr: syscall.EIO,
		status:   map[string]string{"10": status(10, "S (sleeping)", "20004\t20004\t20004\t20004")},
	})
	if got, err := livePolicedUIDs(policed); err == nil || fmt.Sprint(got) != "[20004]" {
		t.Fatalf("partial listing: %v, %v", got, err)
	}
}
