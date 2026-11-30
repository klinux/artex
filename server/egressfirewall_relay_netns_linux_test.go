//go:build linux

package server

// Netns test of the SOCKS5 UDP relay binding (send-time owner check) against
// the kernel: the taskFirewall with the real nft backend and the relay guard
// the server installs on traffic, in a user + network namespace.
//
//	go test -c -o /tmp/artex-p3a-bin/server.test ./server
//	cd server && ARTEX_NETNS_TEST=1 PATH=/usr/bin:/bin /tmp/artex-p3a-bin/server.test \
//	    -test.run '^TestRelayOwnerNetns$' -test.v -test.count=1
//
// The relay socket is the server's (root of the namespace); clients send as
// the task uids with setpriv. Run in `on` and in `audit` (the binding
// enforces in both).

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egressfw"
	"github.com/Autumn-27/artex/traffic"
)

const (
	envRlnsInner   = "ARTEX_RLNS_INNER"
	envRlnsHelper  = "ARTEX_RLNS_HELPER"
	envRlnsDst     = "ARTEX_RLNS_DST"
	envRlnsSrc     = "ARTEX_RLNS_SRC"
	rlnsInnerMark  = "RLNS-INNER-STARTED"
	rlnsReadWindow = 700 * time.Millisecond
)

// TestRelayOwnerNetnsHelper is a UDP client run as a task uid: it binds
// ARTEX_RLNS_SRC with SO_REUSEADDR, prints "BOUND <addr>", then for each
// stdin line "send <payload>" sends to ARTEX_RLNS_DST and prints "SENT" or
// "SENDERR <err>". It closes its socket and exits at EOF.
func TestRelayOwnerNetnsHelper(t *testing.T) {
	if os.Getenv(envRlnsHelper) != "udp" {
		t.Skip("helper process only")
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1) })
		if err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", os.Getenv(envRlnsSrc))
	if err != nil {
		fmt.Println("BINDERR", err)
		os.Exit(3)
	}
	dst, err := net.ResolveUDPAddr("udp4", os.Getenv(envRlnsDst))
	if err != nil {
		fmt.Println("BINDERR", err)
		os.Exit(3)
	}
	fmt.Println("BOUND", pc.LocalAddr())
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if p, ok := strings.CutPrefix(sc.Text(), "send "); ok {
			if _, err := pc.WriteTo([]byte(p), dst); err != nil {
				fmt.Println("SENDERR", err)
			} else {
				fmt.Println("SENT")
			}
		}
	}
	pc.Close()
	os.Exit(0)
}

func TestRelayOwnerNetns(t *testing.T) {
	if os.Getenv(envFwNetns) != "1" {
		t.Skip("set ARTEX_NETNS_TEST=1 to run the network namespace integration test")
	}
	if os.Getenv(envRlnsInner) == "1" {
		for _, enforce := range []bool{true, false} {
			name := "on"
			if !enforce {
				name = "audit"
			}
			t.Run(name, func(t *testing.T) { rlnsInner(t, enforce) })
		}
		return
	}
	for _, tool := range []string{"unshare", "setpriv", "ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found: %v", tool, err)
		}
	}
	dir, err := os.MkdirTemp("", "artex-rlns-")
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
	cmd := exec.Command("unshare", "-r", "--map-auto", "-n", bin, "-test.run", "^TestRelayOwnerNetns$", "-test.v", "-test.count=1")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, envFwNetns + "=1", envRlnsInner + "=1", envFwNetnsBin + "=" + bin}
	out, err := cmd.CombinedOutput()
	t.Logf("namespace run:\n%s", out)
	if err != nil {
		if !strings.Contains(string(out), rlnsInnerMark) {
			t.Skipf("cannot create the user+net namespace here: %v", err)
		}
		t.Fatalf("namespace run failed: %v", err)
	}
	if !strings.Contains(string(out), "--- PASS: TestRelayOwnerNetns") {
		t.Fatal("inner test did not pass")
	}
}

// rlnsClient is a running helper: one UDP socket of uid.
type rlnsClient struct {
	cmd   *exec.Cmd
	in    io.WriteCloser
	out   *bufio.Scanner
	bound string
}

func rlnsStart(t *testing.T, uid int, src, dst string) *rlnsClient {
	t.Helper()
	id := strconv.Itoa(uid)
	cmd := exec.Command("setpriv", "--reuid", id, "--regid", id, "--clear-groups", "--",
		os.Getenv(envFwNetnsBin), "-test.run", "^TestRelayOwnerNetnsHelper$")
	cmd.Env = []string{"PATH=/usr/bin:/bin", envRlnsHelper + "=udp", envRlnsSrc + "=" + src, envRlnsDst + "=" + dst}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &rlnsClient{cmd: cmd, in: in, out: bufio.NewScanner(stdout)}
	line := c.line(t)
	b, ok := strings.CutPrefix(line, "BOUND ")
	if !ok {
		t.Fatalf("uid %d: bind %s: %s", uid, src, line)
	}
	c.bound = b
	return c
}

func (c *rlnsClient) line(t *testing.T) string {
	t.Helper()
	for c.out.Scan() {
		l := strings.TrimSpace(c.out.Text())
		if strings.HasPrefix(l, "BOUND") || strings.HasPrefix(l, "BINDERR") || strings.HasPrefix(l, "SENT") || strings.HasPrefix(l, "SENDERR") {
			return l
		}
	}
	t.Fatalf("helper ended: %v", c.out.Err())
	return ""
}

// send sends payload and returns the helper's report (SENT / SENDERR ...).
func (c *rlnsClient) send(t *testing.T, payload string) string {
	t.Helper()
	if _, err := fmt.Fprintf(c.in, "send %s\n", payload); err != nil {
		t.Fatal(err)
	}
	return c.line(t)
}

func (c *rlnsClient) close() {
	c.in.Close()
	_ = c.cmd.Wait()
}

// rlnsRelay collects what reaches the relay socket.
type rlnsRelay struct {
	conn *net.UDPConn
	got  chan string
}

func rlnsListen(t *testing.T) *rlnsRelay {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r := &rlnsRelay{conn: c, got: make(chan string, 64)}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r.got <- fmt.Sprintf("%s from %s", buf[:n], from)
		}
	}()
	return r
}

// received drains what arrived within the read window.
func (r *rlnsRelay) received() []string {
	var out []string
	deadline := time.After(rlnsReadWindow)
	for {
		select {
		case s := <-r.got:
			out = append(out, s)
		case <-deadline:
			return out
		}
	}
}

func rlnsExpect(t *testing.T, r *rlnsRelay, what string, want ...string) {
	t.Helper()
	got := r.received()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("FAIL %s: relay received %q, want %q", what, got, want)
		return
	}
	t.Logf("ok   %s: relay received %q", what, got)
}

var rlnsCounter = regexp.MustCompile(`@relay_port4 counter packets (\d+)`)

// rlnsDropped is the relay drop rule's packet counter.
func rlnsDropped(t *testing.T) int {
	t.Helper()
	out := fwnsRun(t, "nft", "list", "chain", "inet", fwnsTable, "output")
	m := rlnsCounter.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no relay drop counter in:\n%s", out)
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func rlnsSetSize(t *testing.T, set string) int {
	t.Helper()
	st, err := egressfw.Inspect(context.Background(), fwnsTable)
	if err != nil {
		t.Fatal(err)
	}
	return st.Sets[set]
}

func rlnsInner(t *testing.T, enforce bool) {
	fmt.Println(rlnsInnerMark)
	ctx := context.Background()
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("lo up: %v %s", err, out)
	}
	src := &fakePins{pins: map[pgdb.TargetScopeRef][]*pgdb.TargetPin{},
		active: []firewallScope{{UID: fwnsUIDA, Scope: fwTaskA}, {UID: fwnsUIDB, Scope: fwTaskB}}}
	fw := newTaskFirewall(firewallOptions{
		Enforce:    enforce,
		Policed:    []egressfw.UIDRange{{First: 20000, Last: 29999}, {First: fwnsUntasked, Last: fwnsUntasked}},
		Untasked:   fwnsUntasked,
		Resolvers:  []netip.AddrPort{},
		Source:     src.source(),
		Backend:    nftBackend(),
		FailClosed: (&failClosedLog{}).hook,
	})
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		scope pgdb.TargetScopeRef
		uid   uint32
	}{{fwTaskA, fwnsUIDA}, {fwTaskB, fwnsUIDB}} {
		if err := fw.ensureScope(ctx, s.scope, s.uid); err != nil {
			t.Fatal(err)
		}
	}
	var guard traffic.RelayGuard = firewallRelayGuard{fw: fw}

	relay := rlnsListen(t)
	raddr := relay.conn.LocalAddr().(*net.UDPAddr).AddrPort()
	release, err := guard.RelayPortOpened(fwnsUIDA, raddr)
	if err != nil {
		t.Fatal(err)
	}
	fwnsNoDrift(t, fw)

	t.Log("== (a) the owner's datagrams reach its relay")
	owner := rlnsStart(t, fwnsUIDA, "127.0.0.1:0", raddr.String())
	defer owner.close()
	if r := owner.send(t, "a1"); r != "SENT" {
		t.Fatalf("owner send: %s", r)
	}
	rlnsExpect(t, relay, "owner", "a1 from "+owner.bound)

	t.Log("== (b) send-then-close: another uid shares the owner's port (SO_REUSEADDR), sends, closes")
	before := rlnsDropped(t)
	for i := 0; i < 3; i++ {
		sneak := rlnsStart(t, fwnsUIDB, owner.bound, raddr.String())
		if sneak.bound != owner.bound {
			t.Fatalf("the second uid did not share the owner's port: %s vs %s", sneak.bound, owner.bound)
		}
		r := sneak.send(t, "b-sneak")
		sneak.close() // closed at once: a lookup after the read would find only the owner
		if !strings.Contains(r, "not permitted") {
			t.Errorf("FAIL the foreign send was not refused at send time: %s", r)
		}
	}
	rlnsExpect(t, relay, "send-then-close by another uid")
	if after := rlnsDropped(t); after < before+3 {
		t.Errorf("FAIL relay drop counter %d -> %d, want +3", before, after)
	} else {
		t.Logf("ok   relay drop counter %d -> %d", before, after)
	}
	if r := owner.send(t, "a2"); r != "SENT" {
		t.Fatalf("owner send: %s", r)
	}
	rlnsExpect(t, relay, "owner after the foreign sends", "a2 from "+owner.bound)

	t.Log("== (c) other uids from their own port are dropped: a task, the untasked executor, root")
	for _, uid := range []int{fwnsUIDB, fwnsUntasked} {
		c := rlnsStart(t, uid, "127.0.0.1:0", raddr.String())
		r := c.send(t, "other")
		c.close()
		if !strings.Contains(r, "not permitted") {
			t.Errorf("FAIL uid %d send: %s", uid, r)
		}
	}
	rc, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(raddr))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rc.Write([]byte("root")); err == nil {
		t.Errorf("FAIL root (not policed, not the owner) could send to the relay")
	}
	rc.Close()
	rlnsExpect(t, relay, "other uids")

	t.Log("== watchdog: relay sets flushed from outside are rendered again")
	fwnsRun(t, "nft", "flush", "set", "inet", fwnsTable, "relay_own4")
	fwnsRun(t, "nft", "flush", "set", "inet", fwnsTable, "relay_port4")
	if d, err := fw.check(ctx); err != nil || len(d) == 0 {
		t.Fatalf("watchdog: drift %q err %v", d, err)
	}
	fwnsNoDrift(t, fw)
	c := rlnsStart(t, fwnsUIDB, "127.0.0.1:0", raddr.String())
	if r := c.send(t, "b-after"); !strings.Contains(r, "not permitted") {
		t.Errorf("FAIL after the re-render: %s", r)
	}
	c.close()
	if r := owner.send(t, "a3"); r != "SENT" {
		t.Fatalf("owner send: %s", r)
	}
	rlnsExpect(t, relay, "after the re-render", "a3 from "+owner.bound)

	t.Log("== (d) association close: socket closed, then the binding removed")
	relay.conn.Close()
	release()
	release() // once
	fwnsNoDrift(t, fw)
	if n, m := rlnsSetSize(t, "relay_own4"), rlnsSetSize(t, "relay_port4"); n != 0 || m != 0 {
		t.Errorf("FAIL relay sets not emptied: %d, %d", n, m)
	}
	// Nothing is bound there any more; in `on` the port is not a local
	// listener either, so the owner is refused by its chain.
	if enforce {
		re := rlnsListen(t) // a fresh socket, unbound to any owner
		defer re.conn.Close()
		c := rlnsStart(t, fwnsUIDA, "127.0.0.1:0", re.conn.LocalAddr().String())
		_ = c.send(t, "a-unbound")
		c.close()
		rlnsExpect(t, re, "owner to an unbound loopback port (on)")
	}

	t.Log("== (e) a binding that cannot be installed is refused")
	fwnsRun(t, "nft", "delete", "table", "inet", fwnsTable)
	re2 := rlnsListen(t)
	defer re2.conn.Close()
	if _, err := guard.RelayPortOpened(fwnsUIDA, re2.conn.LocalAddr().(*net.UDPAddr).AddrPort()); err == nil {
		t.Errorf("FAIL a binding was reported installed without the table")
	} else {
		t.Logf("ok   refused: %v", err)
	}
	if len(fw.relays) != 0 {
		t.Errorf("FAIL the refused binding was recorded: %+v", fw.relays)
	}
	if _, err := fw.check(ctx); err != nil {
		t.Fatal(err)
	}
	fwnsNoDrift(t, fw)
	fwnsRun(t, "nft", "delete", "table", "inet", fwnsTable) // the next subtest starts clean
}
