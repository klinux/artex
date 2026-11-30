//go:build linux

package server

// Integration test of the firewall wiring (P3a) against the kernel: the
// taskFirewall with the real nft backend, in a user + network namespace an
// unprivileged user can create, with a fake pin source (no database).
//
//	go test -c -o /tmp/artex-p3a-bin/server.test ./server
//	cd server && ARTEX_NETNS_TEST=1 PATH=/usr/bin:/bin /tmp/artex-p3a-bin/server.test \
//	    -test.run '^TestFirewallNetns$' -test.v -test.count=1
//
// Needs unshare (util-linux, --map-auto and a /etc/subuid range), setpriv,
// ip and nft, and unprivileged user namespaces; skips otherwise. The binary
// re-executes itself under `unshare -r --map-auto -n`; inside it is root of
// the namespace (the server) and probes as the task uids with setpriv.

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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egressfw"
)

const (
	envFwNetns       = "ARTEX_NETNS_TEST"
	envFwNetnsInner  = "ARTEX_FWNS_INNER"
	envFwNetnsBin    = "ARTEX_FWNS_BIN"
	envFwHelper      = "ARTEX_FWNS_HELPER"
	envFwHelperAddr  = "ARTEX_FWNS_ADDR"
	fwInnerMarker    = "FWNS-INNER-STARTED"
	fwnsUIDA         = 20001
	fwnsUIDB         = 20002
	fwnsUntasked     = 10001
	fwnsProxy        = "127.0.0.1:18788"
	fwnsOtherLo      = "127.0.0.1:18999" // another loopback listener (the API)
	fwnsCDP          = "127.0.0.1:18222" // a run-time listener (RenderLocal)
	fwnsPinned       = "10.210.0.1"
	fwnsUnpinned     = "10.210.0.2"
	fwnsAdded        = "10.210.0.3"
	fwnsFlip         = "10.210.0.4"
	fwnsResolver     = "10.213.0.53"
	fwnsTargetPort   = 9000
	fwnsTable        = firewallTable
	fwnsConnectLimit = 2 * time.Second
)

// TestFirewallNetnsHelper is the client the namespace test runs as each uid.
func TestFirewallNetnsHelper(t *testing.T) {
	mode := os.Getenv(envFwHelper)
	if mode == "" {
		t.Skip("helper process only")
	}
	addr := os.Getenv(envFwHelperAddr)
	switch mode {
	case "tcp":
		c, err := net.DialTimeout("tcp", addr, fwnsConnectLimit)
		if err != nil {
			fmt.Println("DENIED", err)
			os.Exit(3)
		}
		_ = c.SetDeadline(time.Now().Add(fwnsConnectLimit))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			fmt.Println("DENIED read", err)
			os.Exit(3)
		}
		fmt.Print("REPLY ", line)
	}
	os.Exit(0)
}

func TestFirewallNetns(t *testing.T) {
	if os.Getenv(envFwNetns) != "1" {
		t.Skip("set ARTEX_NETNS_TEST=1 to run the network namespace integration test")
	}
	if os.Getenv(envFwNetnsInner) == "1" {
		fwnsInner(t)
		return
	}
	for _, tool := range []string{"unshare", "setpriv", "ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found: %v", tool, err)
		}
	}
	// The binary must be executable by the task uids.
	dir, err := os.MkdirTemp("", "artex-fwns-")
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
	cmd := exec.Command("unshare", "-r", "--map-auto", "-n", bin, "-test.run", "^TestFirewallNetns$", "-test.v", "-test.count=1")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, envFwNetns + "=1", envFwNetnsInner + "=1", envFwNetnsBin + "=" + bin}
	out, err := cmd.CombinedOutput()
	t.Logf("namespace run:\n%s", out)
	if err != nil {
		if !strings.Contains(string(out), fwInnerMarker) {
			t.Skipf("cannot create the user+net namespace here: %v", err)
		}
		t.Fatalf("namespace run failed: %v", err)
	}
	if !strings.Contains(string(out), "--- PASS: TestFirewallNetns") {
		t.Fatal("inner test did not pass")
	}
}

func fwnsCopy(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func fwnsRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// fwnsServe answers each connection with "ok <addr> uid=<client owner>".
func fwnsServe(t *testing.T, addr string) {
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
			peer := c.RemoteAddr().(*net.TCPAddr).AddrPort()
			local := c.LocalAddr().(*net.TCPAddr).AddrPort()
			owner := "?"
			if uid, err := egressfw.SocketOwner(peer, local); err == nil {
				owner = strconv.FormatUint(uint64(uid), 10)
			}
			fmt.Fprintf(c, "ok %s uid=%s\n", addr, owner)
			c.Close()
		}
	}()
}

type fwnsProbe struct {
	uid   int
	addr  string
	allow bool
	reply string
}

// fwnsDial connects as uid; ok is whether a reply came back.
func fwnsDial(uid int, addr string) (bool, string) {
	bin := os.Getenv(envFwNetnsBin)
	id := strconv.Itoa(uid)
	cmd := exec.Command("setpriv", "--reuid", id, "--regid", id, "--clear-groups", "--", bin, "-test.run", "^TestFirewallNetnsHelper$")
	cmd.Env = []string{"PATH=/usr/bin:/bin", envFwHelper + "=tcp", envFwHelperAddr + "=" + addr}
	out, err := cmd.CombinedOutput()
	return err == nil, strings.TrimSpace(string(out))
}

func fwnsCheck(t *testing.T, probes ...fwnsProbe) {
	t.Helper()
	for _, p := range probes {
		ok, out := fwnsDial(p.uid, p.addr)
		switch {
		case ok != p.allow:
			t.Errorf("FAIL uid %d -> %s: allowed=%v, want %v: %s", p.uid, p.addr, ok, p.allow, out)
		case ok && !strings.Contains(out, p.reply):
			t.Errorf("FAIL uid %d -> %s: reply %q lacks %q", p.uid, p.addr, out, p.reply)
		default:
			t.Logf("ok   uid %d -> %s allowed=%v", p.uid, p.addr, ok)
		}
	}
}

func fwnsTarget(ip string) string { return net.JoinHostPort(ip, strconv.Itoa(fwnsTargetPort)) }

// fwnsNoDrift asserts the kernel holds what the firewall applied.
func fwnsNoDrift(t *testing.T, fw *taskFirewall) {
	t.Helper()
	d, err := fw.check(context.Background())
	if err != nil || len(d) != 0 {
		t.Fatalf("watchdog found drift %q (err %v)\n%s", d, err, fwnsList(t))
	}
}

func fwnsList(t *testing.T) string {
	out, _ := exec.Command("nft", "list", "table", "inet", fwnsTable).CombinedOutput()
	return string(out)
}

func fwnsInner(t *testing.T) {
	fmt.Println(fwInnerMarker)
	ctx := context.Background()
	fwnsRun(t, "ip", "link", "set", "lo", "up")
	for _, a := range []string{fwnsPinned, fwnsUnpinned, fwnsAdded, fwnsFlip, fwnsResolver} {
		fwnsRun(t, "ip", "addr", "add", a+"/32", "dev", "lo")
	}
	for _, a := range []string{fwnsProxy, fwnsOtherLo, fwnsCDP, fwnsTarget(fwnsPinned), fwnsTarget(fwnsUnpinned), fwnsTarget(fwnsAdded), fwnsTarget(fwnsFlip)} {
		fwnsServe(t, a)
	}

	src := &fakePins{pins: map[pgdb.TargetScopeRef][]*pgdb.TargetPin{}}
	var cdp atomic.Bool
	fc := &failClosedLog{}
	opts := firewallOptions{
		Enforce:  true,
		Policed:  []egressfw.UIDRange{{First: 20000, Last: 29999}, {First: fwnsUntasked, Last: fwnsUntasked}},
		Untasked: fwnsUntasked,
		Locals: func() (tcp, udp []netip.AddrPort) {
			tcp = []netip.AddrPort{netip.MustParseAddrPort(fwnsProxy)}
			if cdp.Load() {
				tcp = append(tcp, netip.MustParseAddrPort(fwnsCDP))
			}
			return tcp, nil
		},
		Resolvers:  []netip.AddrPort{netip.MustParseAddrPort(fwnsResolver + ":53")},
		Source:     src.source(),
		Backend:    nftBackend(),
		FailClosed: fc.hook,
	}
	fw := newTaskFirewall(opts)
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	fwnsNoDrift(t, fw)

	t.Log("== allocation: task A's uid gets its chain with its pin")
	src.set(fwTaskA, pin("a.example", 0, fwnsPinned))
	if err := fw.ensureScope(ctx, fwTaskA, fwnsUIDA); err != nil {
		t.Fatal(err)
	}
	if err := fw.ensureScope(ctx, fwTaskB, fwnsUIDB); err != nil {
		t.Fatal(err)
	}
	fwnsNoDrift(t, fw)
	fwnsCheck(t,
		fwnsProbe{fwnsUIDA, fwnsTarget(fwnsPinned), true, "uid=20001"},
		fwnsProbe{fwnsUIDA, fwnsProxy, true, "uid=20001"}, // the proxy, attributed
		fwnsProbe{fwnsUIDA, fwnsTarget(fwnsUnpinned), false, ""},
		fwnsProbe{fwnsUIDA, fwnsOtherLo, false, ""},
		fwnsProbe{fwnsUIDA, fwnsCDP, false, ""},                    // not listed yet
		fwnsProbe{fwnsUIDB, fwnsTarget(fwnsPinned), false, ""},     // A's pin
		fwnsProbe{fwnsUIDB, fwnsProxy, true, "uid=20002"},          // B: proxy only
		fwnsProbe{fwnsUntasked, fwnsTarget(fwnsPinned), false, ""}, // untasked: proxy only
		fwnsProbe{fwnsUntasked, fwnsProxy, true, "uid=10001"},
		fwnsProbe{-0, fwnsTarget(fwnsUnpinned), true, "uid=0"}, // the server is not policed
	)

	t.Log("== run-time listener (CDP proxy)")
	cdp.Store(true)
	if err := fw.refreshLocal(ctx); err != nil {
		t.Fatal(err)
	}
	fwnsNoDrift(t, fw)
	fwnsCheck(t, fwnsProbe{fwnsUIDA, fwnsCDP, true, "uid=20001"})
	cdp.Store(false)
	if err := fw.refreshLocal(ctx); err != nil {
		t.Fatal(err)
	}
	fwnsCheck(t, fwnsProbe{fwnsUIDA, fwnsCDP, false, ""})

	t.Log("== pin added, then the first one revoked")
	src.set(fwTaskA, pin("a.example", 0, fwnsPinned, fwnsAdded))
	fw.refreshScope(ctx, fwTaskA, "pin approved")
	fwnsNoDrift(t, fw)
	fwnsCheck(t, fwnsProbe{fwnsUIDA, fwnsTarget(fwnsAdded), true, ""}, fwnsProbe{fwnsUIDB, fwnsTarget(fwnsAdded), false, ""})
	src.set(fwTaskA, pin("a.example", 0, fwnsAdded))
	fw.refreshScope(ctx, fwTaskA, "pin revoked")
	fwnsNoDrift(t, fw)
	fwnsCheck(t, fwnsProbe{fwnsUIDA, fwnsTarget(fwnsPinned), false, ""}, fwnsProbe{fwnsUIDA, fwnsTarget(fwnsAdded), true, ""})

	t.Log("== updates are atomic: a kept destination never sees a gap while another flips")
	var stop atomic.Bool
	var gaps, probes atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if ok, _ := fwnsDial(fwnsUIDA, fwnsTarget(fwnsAdded)); !ok {
				gaps.Add(1)
			}
			probes.Add(1)
		}
	}()
	for i := 0; i < 40; i++ {
		if i%2 == 0 {
			src.set(fwTaskA, pin("a.example", 0, fwnsAdded), pin("flip.example", 9000, fwnsFlip))
		} else {
			src.set(fwTaskA, pin("a.example", 0, fwnsAdded))
		}
		fw.refreshScope(ctx, fwTaskA, "flip")
	}
	for probes.Load() < 20 {
		time.Sleep(10 * time.Millisecond)
	}
	stop.Store(true)
	wg.Wait()
	if gaps.Load() != 0 {
		t.Errorf("the kept destination was refused %d time(s) out of %d during the updates", gaps.Load(), probes.Load())
	}
	t.Logf("ok   %d probes during 40 updates, no gap", probes.Load())
	fwnsNoDrift(t, fw)

	t.Log("== an agent process cannot alter the table")
	before := fwnsList(t)
	for _, args := range [][]string{
		{"flush", "table", "inet", fwnsTable},
		{"delete", "table", "inet", fwnsTable},
		{"add", "element", "inet", fwnsTable, "t20001_any4", "{", "0.0.0.0/1", "}"},
	} {
		id := strconv.Itoa(fwnsUIDA)
		out, err := exec.Command("setpriv", append([]string{"--reuid", id, "--regid", id, "--clear-groups", "--", "nft"}, args...)...).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "Operation not permitted") {
			t.Errorf("FAIL nft %s as uid %d: err=%v out=%s", strings.Join(args, " "), fwnsUIDA, err, out)
		} else {
			t.Logf("ok   nft %s as uid %d: %s", args[0], fwnsUIDA, strings.TrimSpace(firstNftLine(string(out))))
		}
	}
	// Through the real executor shim (as every agent process starts): the
	// bounding set has no NET_ADMIN, and nft is refused.
	homes, tmps := t.TempDir(), t.TempDir()
	for _, d := range []string{homes, tmps} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	shim := func(args ...string) (string, error) {
		bin := os.Getenv(envFwNetnsBin)
		cmd := exec.Command(bin, append([]string{execDropArg, strconv.Itoa(fwnsUIDA), strconv.Itoa(fwnsUIDA), "--"}, args...)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", envExecLayout + "=per-task", envExecUIDRange + "=20000-29999",
			envExecHomes + "=" + homes, envExecTmps + "=" + tmps}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	status, err := shim("cat", "/proc/self/status")
	if err != nil {
		t.Fatalf("shim: %v\n%s", err, status)
	}
	if bnd := procStatusField(status, "CapBnd"); bnd == "" || capBit(t, bnd, 12) || capBit(t, bnd, 13) || capBit(t, bnd, 21) {
		t.Errorf("FAIL the shim left NET_ADMIN, NET_RAW or SYS_ADMIN in the bounding set: CapBnd=%s", bnd)
	} else if procStatusField(status, "Uid") == "" || !strings.HasPrefix(procStatusField(status, "Uid"), "20001") {
		t.Errorf("FAIL the shim did not drop to the task uid: %s", procStatusField(status, "Uid"))
	} else {
		t.Logf("ok   shim: uid %s, CapBnd=%s, CapEff=%s", procStatusField(status, "Uid"), procStatusField(status, "CapBnd"), procStatusField(status, "CapEff"))
	}
	if out, err := shim("nft", "flush", "table", "inet", fwnsTable); err == nil || !strings.Contains(out, "Operation not permitted") {
		t.Errorf("FAIL nft flush through the shim: err=%v out=%s", err, out)
	} else {
		t.Logf("ok   nft flush through the shim: %s", strings.TrimSpace(firstNftLine(out)))
	}
	if after := fwnsList(t); after != before {
		t.Errorf("FAIL the table changed:\n%s\n---\n%s", before, after)
	}
	fwnsNoDrift(t, fw)

	t.Log("== release: the chain goes, the uid is closed")
	if err := fw.removeUID(ctx, fwnsUIDA); err != nil {
		t.Fatal(err)
	}
	if err := fw.removeUID(ctx, fwnsUIDA); err != nil {
		t.Fatalf("remove is idempotent: %v", err)
	}
	fwnsNoDrift(t, fw)
	fwnsCheck(t,
		fwnsProbe{fwnsUIDA, fwnsTarget(fwnsAdded), false, ""},
		fwnsProbe{fwnsUIDA, fwnsProxy, true, "uid=20001"},
	)
	if strings.Contains(fwnsList(t), "t20001") {
		t.Errorf("FAIL t20001 left in the table:\n%s", fwnsList(t))
	}

	t.Log("== watchdog: the table deleted from outside is rendered again")
	src.set(fwTaskB, pin("b.example", 0, fwnsPinned))
	fw.refreshScope(ctx, fwTaskB, "pin approved")
	src.active = []firewallScope{{UID: fwnsUIDB, Scope: fwTaskB}}
	fwnsRun(t, "nft", "delete", "table", "inet", fwnsTable)
	fwnsCheck(t, fwnsProbe{fwnsUIDB, fwnsTarget(fwnsUnpinned), true, ""}) // the gap the watchdog closes
	d, err := fw.check(ctx)
	if err != nil || len(d) == 0 || d[0] != "table missing" {
		t.Fatalf("watchdog: drift %q err %v", d, err)
	}
	fwnsNoDrift(t, fw)
	fwnsCheck(t,
		fwnsProbe{fwnsUIDB, fwnsTarget(fwnsUnpinned), false, ""},
		fwnsProbe{fwnsUIDB, fwnsTarget(fwnsPinned), true, "uid=20002"},
	)
	if len(fc.got()) != 0 {
		t.Fatalf("re-applied: nothing fails closed, got %v", fc.got())
	}

	t.Log("== watchdog: a chain flushed from outside is detected")
	fwnsRun(t, "nft", "flush", "chain", "inet", fwnsTable, "output")
	if d, err := fw.check(ctx); err != nil || len(d) == 0 {
		t.Fatalf("flushed output chain not detected: %q %v", d, err)
	} else {
		t.Logf("ok   detected: %s", strings.Join(d, "; "))
	}
	fwnsNoDrift(t, fw)
	fwnsCheck(t, fwnsProbe{fwnsUIDB, fwnsTarget(fwnsUnpinned), false, ""})

	t.Log("== watchdog: the table cannot be restored -> every policed uid fails closed")
	fwnsRun(t, "nft", "delete", "table", "inet", fwnsTable)
	realApply := fw.o.Backend.apply
	fw.o.Backend.apply = func(context.Context, string) error { return errors.New("nft: simulated failure") }
	if _, err := fw.check(ctx); err == nil {
		t.Fatal("expected the re-apply to fail")
	}
	got := fc.got()
	if len(got) != 2 || !(got[0] == fwnsUIDB || got[1] == fwnsUIDB) {
		t.Fatalf("failed closed: %v (want %d and %d)", got, fwnsUIDB, fwnsUntasked)
	}
	if fw.spawnAllowed(fwnsUIDB) == nil || fw.spawnAllowed(fwnsUntasked) == nil {
		t.Fatal("no process may start while the table is missing")
	}
	fw.o.Backend.apply = realApply
	if _, err := fw.check(ctx); err != nil {
		t.Fatal(err)
	}
	if fw.spawnAllowed(fwnsUIDB) != nil {
		t.Fatal("restored: processes may start again")
	}
	fwnsCheck(t, fwnsProbe{fwnsUIDB, fwnsTarget(fwnsUnpinned), false, ""})

	t.Log("== audit: log-only, nothing dropped")
	opts.Enforce = false
	audit := newTaskFirewall(opts)
	if err := audit.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	if err := audit.ensureScope(ctx, fwTaskB, fwnsUIDB); err != nil {
		t.Fatal(err)
	}
	fwnsNoDrift(t, audit)
	fwnsCheck(t,
		fwnsProbe{fwnsUIDB, fwnsTarget(fwnsUnpinned), true, "uid=20002"},
		fwnsProbe{fwnsUIDA, fwnsTarget(fwnsUnpinned), true, "uid=20001"},
		fwnsProbe{fwnsUIDA, fwnsOtherLo, true, "uid=20001"},
	)
	listing := fwnsList(t)
	for _, want := range []string{`log prefix "artex-egress t20002 "`, `log prefix "artex-egress policed "`, `log prefix "artex-egress deny "`} {
		if !strings.Contains(listing, want) {
			t.Errorf("audit ruleset lacks %s", want)
		}
	}
	if strings.Contains(listing, "reject") {
		t.Errorf("audit must not reject:\n%s", listing)
	}
	// The would-be rejections were counted by the accepting verdicts.
	if !auditCounted(listing) {
		t.Errorf("no audit verdict counted a packet:\n%s", listing)
	}
}

func firstNftLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "Error") || strings.Contains(l, "not permitted") {
			return l
		}
	}
	return s
}

func procStatusField(status, key string) string {
	for _, l := range strings.Split(status, "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && k == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func capBit(t *testing.T, hex string, bit uint) bool {
	t.Helper()
	v, err := strconv.ParseUint(hex, 16, 64)
	if err != nil {
		t.Fatalf("capability mask %q: %v", hex, err)
	}
	return v&(1<<bit) != 0
}

// auditCounted: some "counter packets N accept" with N > 0 (a packet the
// enforcing ruleset would have rejected).
func auditCounted(listing string) bool {
	for _, l := range strings.Split(listing, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "counter packets ") || !strings.HasSuffix(l, " accept") {
			continue
		}
		f := strings.Fields(l)
		if len(f) >= 3 {
			if n, err := strconv.Atoi(f[2]); err == nil && n > 0 {
				return true
			}
		}
	}
	return false
}
