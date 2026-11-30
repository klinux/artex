//go:build linux

package server

// Netns test of the direct-flow teardown (P3c) against the kernel: the
// taskFirewall with the real nft backend and the production teardown
// (SOCK_DESTROY, then conntrack by mark), in a user + network namespace.
//
//	go test -c -o /tmp/artex-p3c-bin/server.test ./server
//	cd server && ARTEX_NETNS_TEST=1 PATH=/usr/bin:/bin /tmp/artex-p3c-bin/server.test \
//	    -test.run '^TestTeardownNetns$' -test.v -test.count=1
//
// Established direct TCP flows of two task uids (setpriv) to echo servers of
// the namespace root: revoking one uid's pin ends that uid's flow to it (the
// socket destroyed, or its next packet rejected where SOCK_DESTROY is
// missing) and its conntrack entry, and leaves its flow to a kept
// destination and the other uid's flow to the same address alone.
// conntrack(8), when installed, checks the entries independently.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egressfw"
)

const (
	envTdnsInner  = "ARTEX_TDNS_INNER"
	envTdnsHelper = "ARTEX_TDNS_HELPER"
	envTdnsAddr   = "ARTEX_TDNS_ADDR"
	tdnsInnerMark = "TDNS-INNER-STARTED"
	tdnsShared    = "10.230.0.1" // pinned by A (then revoked) and by B
	tdnsKept      = "10.230.0.3" // pinned by A, kept
	tdnsPort      = 9200
	tdnsProxy     = "127.0.0.1:18788" // a local listener every policed uid keeps
	tdnsUIDC      = 20003             // a chain before the crash, released while the server is down
	tdnsUIDD      = 20004             // never active: a leftover process
)

// TestTeardownNetnsHelper holds one TCP connection as a task uid: it
// connects to ARTEX_TDNS_ADDR, prints "CONNECTED", then for each stdin line
// sends it and prints "PONG" when it comes back or "ERR <err>".
func TestTeardownNetnsHelper(t *testing.T) {
	if os.Getenv(envTdnsHelper) != "hold" {
		t.Skip("helper process only")
	}
	c, err := net.DialTimeout("tcp", os.Getenv(envTdnsAddr), 2*time.Second)
	if err != nil {
		fmt.Println("DIALERR", err)
		os.Exit(3)
	}
	fmt.Println("CONNECTED", c.LocalAddr())
	r := bufio.NewReader(c)
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		_, err := c.Write([]byte(sc.Text() + "\n"))
		if err == nil {
			var l string
			if l, err = r.ReadString('\n'); err == nil && strings.TrimSpace(l) != sc.Text() {
				err = fmt.Errorf("bad echo %q", l)
			}
		}
		if err != nil {
			fmt.Println("ERR", err)
		} else {
			fmt.Println("PONG")
		}
	}
	os.Exit(0)
}

func TestTeardownNetns(t *testing.T) {
	if os.Getenv(envFwNetns) != "1" {
		t.Skip("set ARTEX_NETNS_TEST=1 to run the network namespace integration test")
	}
	if os.Getenv(envTdnsInner) == "1" {
		tdnsInner(t)
		return
	}
	for _, tool := range []string{"unshare", "setpriv", "ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found: %v", tool, err)
		}
	}
	dir, err := os.MkdirTemp("", "artex-tdns-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "server.test")
	if err := fwnsCopy(os.Args[0], bin); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("unshare", "-r", "--map-auto", "-n", bin, "-test.run", "^TestTeardownNetns$", "-test.v", "-test.count=1")
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + dir, envFwNetns + "=1", envTdnsInner + "=1", envFwNetnsBin + "=" + bin}
	out, err := cmd.CombinedOutput()
	t.Logf("namespace run:\n%s", out)
	if err != nil {
		if !strings.Contains(string(out), tdnsInnerMark) {
			t.Skipf("cannot create the user+net namespace here: %v", err)
		}
		t.Fatalf("namespace run failed: %v", err)
	}
	if !strings.Contains(string(out), "--- PASS: TestTeardownNetns") {
		t.Fatal("inner test did not pass")
	}
}

// tdnsConn is a helper holding one connection as uid.
type tdnsConn struct {
	name string
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *bufio.Scanner
}

func tdnsHold(t *testing.T, name string, uid int, addr string) *tdnsConn {
	t.Helper()
	bin := os.Getenv(envFwNetnsBin)
	id := strconv.Itoa(uid)
	cmd := exec.Command("setpriv", "--reuid", id, "--regid", id, "--clear-groups", "--", bin, "-test.run", "^TestTeardownNetnsHelper$")
	cmd.Env = []string{"PATH=/usr/bin:/bin", envTdnsHelper + "=hold", envTdnsAddr + "=" + addr}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	pr, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &tdnsConn{name: name, cmd: cmd, in: in, out: bufio.NewScanner(pr)}
	t.Cleanup(func() { in.Close(); _ = cmd.Wait() })
	if l := c.line(t); !strings.HasPrefix(l, "CONNECTED") {
		t.Fatalf("%s: %s", name, l)
	}
	return c
}

func (c *tdnsConn) line(t *testing.T) string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		if c.out.Scan() {
			got <- c.out.Text()
		} else {
			got <- "EOF"
		}
	}()
	select {
	case l := <-got:
		return l
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: no answer", c.name)
		return ""
	}
}

// ping sends one line over the held connection and reports how it went,
// with the time it took.
func (c *tdnsConn) ping(t *testing.T) (string, time.Duration) {
	t.Helper()
	start := time.Now()
	fmt.Fprintln(c.in, "ping")
	return c.line(t), time.Since(start)
}

func (c *tdnsConn) alive(t *testing.T) {
	t.Helper()
	if l, _ := c.ping(t); l != "PONG" {
		t.Errorf("FAIL %s: the flow should be alive: %s", c.name, l)
	} else {
		t.Logf("ok   %s alive", c.name)
	}
}

func (c *tdnsConn) dead(t *testing.T) {
	t.Helper()
	l, took := c.ping(t)
	switch {
	case l == "PONG":
		t.Errorf("FAIL %s: the flow should be ended", c.name)
	case strings.Contains(l, "connection abort"):
		t.Logf("ok   %s ended by SOCK_DESTROY in %v: %s", c.name, took.Round(time.Millisecond), l)
	default:
		t.Logf("ok   %s ended (packets rejected, no destroy) in %v: %s", c.name, took.Round(time.Millisecond), l)
	}
}

// tdnsEcho answers every line of every connection with the same line.
func tdnsEcho(t *testing.T, addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
}

// tdnsCT counts the established conntrack entries with mark uid to dst (conntrack(8));
// -1 when the tool is missing.
func tdnsCT(t *testing.T, uid int, dst string) int {
	t.Helper()
	if _, err := exec.LookPath("conntrack"); err != nil {
		return -1
	}
	out, err := exec.Command("conntrack", "-L", "-m", strconv.Itoa(uid), "-d", dst).Output()
	if err != nil {
		t.Fatalf("conntrack -L: %v", err)
	}
	n := 0
	for _, l := range strings.Split(string(out), "\n") {
		// Established only: a closed connection's entry lingers (TIME_WAIT).
		if strings.Contains(l, "ESTABLISHED") && strings.Contains(l, "dst="+dst+" ") && strings.Contains(l, "mark="+strconv.Itoa(uid)) {
			n++
		}
	}
	return n
}

func tdnsWantCT(t *testing.T, uid int, dst string, want int) {
	t.Helper()
	switch got := tdnsCT(t, uid, dst); {
	case got < 0:
		t.Logf("--   conntrack(8) not installed: entries of uid %d to %s not checked", uid, dst)
	case got != want:
		t.Errorf("FAIL conntrack entries of uid %d to %s: %d, want %d", uid, dst, got, want)
	default:
		t.Logf("ok   conntrack entries of uid %d to %s: %d", uid, dst, got)
	}
}

func tdnsInner(t *testing.T) {
	fmt.Println(tdnsInnerMark)
	ctx := context.Background()
	fwnsRun(t, "ip", "link", "set", "lo", "up")
	for _, a := range []string{tdnsShared, tdnsKept} {
		fwnsRun(t, "ip", "addr", "add", a+"/32", "dev", "lo")
		tdnsEcho(t, net.JoinHostPort(a, strconv.Itoa(tdnsPort)))
	}
	src := &fakePins{pins: map[pgdb.TargetScopeRef][]*pgdb.TargetPin{}}
	fc := &failClosedLog{}
	fw := newTaskFirewall(firewallOptions{
		Enforce:    true,
		Policed:    []egressfw.UIDRange{{First: 20000, Last: 29999}},
		Locals:     func() (tcp, udp []netip.AddrPort) { return nil, nil },
		Source:     src.source(),
		Backend:    nftBackend(),
		Teardown:   directFlowTeardown,
		FailClosed: fc.hook,
	})
	src.active = []firewallScope{{UID: fwnsUIDA, Scope: fwTaskA}, {UID: fwnsUIDB, Scope: fwTaskB}}
	src.set(fwTaskA, pin("shared.example", 0, tdnsShared), pin("kept.example", 0, tdnsKept))
	src.set(fwTaskB, pin("shared.example", 0, tdnsShared))
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	fwnsNoDrift(t, fw)
	target := func(ip string) string { return net.JoinHostPort(ip, strconv.Itoa(tdnsPort)) }

	t.Log("== established direct flows: A to the shared and the kept address, B to the shared one")
	aShared := tdnsHold(t, "A -> shared", fwnsUIDA, target(tdnsShared))
	aKept := tdnsHold(t, "A -> kept", fwnsUIDA, target(tdnsKept))
	bShared := tdnsHold(t, "B -> shared", fwnsUIDB, target(tdnsShared))
	for _, c := range []*tdnsConn{aShared, aKept, bShared} {
		c.alive(t)
	}
	tdnsWantCT(t, fwnsUIDA, tdnsShared, 1)
	tdnsWantCT(t, fwnsUIDA, tdnsKept, 1)
	tdnsWantCT(t, fwnsUIDB, tdnsShared, 1)

	t.Log("== A's pin on the shared address revoked")
	src.set(fwTaskA, pin("kept.example", 0, tdnsKept))
	fw.refreshScope(ctx, fwTaskA, "pin revoked")
	fwnsNoDrift(t, fw)
	tdnsWantCT(t, fwnsUIDA, tdnsShared, 0) // deleted before the next packet
	aShared.dead(t)
	aKept.alive(t)
	bShared.alive(t)
	tdnsWantCT(t, fwnsUIDA, tdnsKept, 1)
	tdnsWantCT(t, fwnsUIDB, tdnsShared, 1)
	if ok, out := fwnsDial(fwnsUIDA, target(tdnsShared)); ok {
		t.Errorf("FAIL a new connection of A to the revoked address: %s", out)
	}

	t.Log("== A released: its remaining direct flow ends too")
	if err := fw.removeUID(ctx, fwnsUIDA); err != nil {
		t.Fatal(err)
	}
	fwnsNoDrift(t, fw)
	aKept.dead(t)
	bShared.alive(t)
	tdnsWantCT(t, fwnsUIDA, tdnsKept, 0)
	tdnsWantCT(t, fwnsUIDB, tdnsShared, 1)
	if got := fc.got(); len(got) != 0 {
		t.Fatalf("nothing may fail closed: %v", got)
	}
	bShared.in.Close()

	tdnsRestart(t)
}

// tdnsRestart: direct flows that exist when the server starts (agent
// processes that outlived a crash) and that the configuration does not keep
// are ended by the start-up sweep, before the firewall is healthy; kept
// flows survive.
func tdnsRestart(t *testing.T) {
	ctx := context.Background()
	t.Log("== restart: no table yet; uid C opens a flow (unmarked: no ruleset yet)")
	fwnsRun(t, "nft", "delete", "table", "inet", fwnsTable)
	tdnsEcho(t, tdnsProxy)
	target := func(ip string) string { return net.JoinHostPort(ip, strconv.Itoa(tdnsPort)) }
	cKept := tdnsHold(t, "C -> kept (before any table)", tdnsUIDC, target(tdnsKept))

	t.Log("== the previous server process: A pinned to both addresses, B to the shared one, C to the kept one")
	src := &fakePins{pins: map[pgdb.TargetScopeRef][]*pgdb.TargetPin{}}
	locals := func() (tcp, udp []netip.AddrPort) { return []netip.AddrPort{netip.MustParseAddrPort(tdnsProxy)}, nil }
	opts := firewallOptions{
		Enforce:  true,
		Policed:  []egressfw.UIDRange{{First: 20000, Last: 29999}},
		Locals:   locals,
		Source:   src.source(),
		Backend:  nftBackend(),
		Teardown: directFlowTeardown,
	}
	fwTaskC := pgdb.TargetScopeRef{TaskID: 3}
	src.active = []firewallScope{{UID: fwnsUIDA, Scope: fwTaskA}, {UID: fwnsUIDB, Scope: fwTaskB}, {UID: tdnsUIDC, Scope: fwTaskC}}
	src.set(fwTaskA, pin("shared.example", 0, tdnsShared), pin("kept.example", 0, tdnsKept))
	src.set(fwTaskB, pin("shared.example", 0, tdnsShared))
	src.set(fwTaskC, pin("kept.example", 0, tdnsKept))
	old := newTaskFirewall(opts)
	if err := old.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	aShared := tdnsHold(t, "A -> shared", fwnsUIDA, target(tdnsShared))
	aKept := tdnsHold(t, "A -> kept", fwnsUIDA, target(tdnsKept))
	aProxy := tdnsHold(t, "A -> proxy", fwnsUIDA, tdnsProxy)
	bShared := tdnsHold(t, "B -> shared", fwnsUIDB, target(tdnsShared))
	for _, c := range []*tdnsConn{cKept, aShared, aKept, aProxy, bShared} {
		c.alive(t)
	}
	tdnsWantCT(t, fwnsUIDA, tdnsShared, 1)

	t.Log("== crash; while the server is down A's pin on the shared address is revoked and C's task released; a new server process starts")
	src.set(fwTaskA, pin("kept.example", 0, tdnsKept))
	src.active = src.active[:2]
	fc := &failClosedLog{}
	opts.Probe, opts.Sweep, opts.FailClosed = egressfw.ProbeTeardown, sweepDirectFlows, fc.hook
	fw := newTaskFirewall(opts)
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	if !fw.swept || !fw.probed || fw.spawnAllowed(fwnsUIDA) != nil {
		t.Fatalf("probed %v, swept %v, spawn %v", fw.probed, fw.swept, fw.spawnAllowed(fwnsUIDA))
	}
	fwnsNoDrift(t, fw)
	aShared.dead(t) // not in A's allow list any more
	cKept.dead(t)   // C is no longer active: only the local listeners and DNS are kept
	aKept.alive(t)  // A's pin
	aProxy.alive(t) // a local listener
	bShared.alive(t)
	tdnsWantCT(t, fwnsUIDA, tdnsShared, 0)
	tdnsWantCT(t, fwnsUIDA, tdnsKept, 1)
	tdnsWantCT(t, fwnsUIDB, tdnsShared, 1)
	if got := fc.got(); len(got) != 0 {
		t.Fatalf("nothing may fail closed: %v", got)
	}

	// A failed probe or sweep fails every uid closed: an inactive policed
	// uid with a live process (a released task's process that outlived its
	// release) is reaped too, through the real reap shim and /proc.
	for _, failing := range []string{"probe", "sweep"} {
		t.Logf("== the %s fails at start-up: inactive uid D's live process is reaped", failing)
		dProc := tdnsSleeper(t, tdnsUIDD)
		fc := &failClosedLog{}
		o := opts
		o.LiveUIDs = livePolicedUIDs
		o.FailClosed = func(uid uint32, scope *pgdb.TargetScopeRef, why string) {
			fc.hook(uid, scope, why)
			if err := reapExecUID(uid); err != nil {
				t.Errorf("FAIL reap uid %d: %v", uid, err)
			}
		}
		o.Probe, o.Sweep = egressfw.ProbeTeardown, sweepDirectFlows
		if failing == "probe" {
			o.Probe = func() error { return errors.New("simulated probe failure") }
		} else {
			o.Sweep = func(egressfw.Sweep) error { return errors.New("simulated sweep failure") }
		}
		saved := firewallTeardownBackoff
		firewallTeardownBackoff = []time.Duration{0, 0}
		f := newTaskFirewall(o)
		err := f.reconcile(ctx, "start-up")
		firewallTeardownBackoff = saved
		if err == nil || !strings.Contains(err.Error(), failing) {
			t.Fatalf("start-up with a failing %s: %v", failing, err)
		}
		if f.spawnAllowed(fwnsUIDA) == nil {
			t.Errorf("FAIL no process may start after a failed %s", failing)
		}
		got := fc.got()
		reaped := false
		for _, uid := range got {
			reaped = reaped || uid == tdnsUIDD
		}
		if !reaped {
			t.Errorf("FAIL inactive uid %d not failed closed: %v", tdnsUIDD, got)
		}
		select {
		case <-dProc:
			t.Logf("ok   uid %d's process reaped (failed closed: %v)", tdnsUIDD, got)
		case <-time.After(3 * time.Second):
			t.Errorf("FAIL uid %d's process survived the failed %s", tdnsUIDD, failing)
		}
		if left, err := processesOfUID(tdnsUIDD); err != nil || len(left) != 0 {
			t.Errorf("FAIL processes of uid %d left: %v %v", tdnsUIDD, left, err)
		}
	}
}

// tdnsSleeper starts a long-lived process as uid; the channel is closed
// when it exits.
func tdnsSleeper(t *testing.T, uid int) <-chan struct{} {
	t.Helper()
	id := strconv.Itoa(uid)
	cmd := exec.Command("setpriv", "--reuid", id, "--regid", id, "--clear-groups", "--", "sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	deadline := time.Now().Add(2 * time.Second)
	for {
		if left, _ := processesOfUID(uint32(uid)); len(left) > 0 {
			return done
		}
		if time.Now().After(deadline) {
			t.Fatalf("the process of uid %d did not start", uid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
