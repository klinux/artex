//go:build linux

package egressfw

// Integration test: applies the rendered ruleset for real, in a user + network
// namespace that an unprivileged user can create, and connects as several uids.
//
//	ARTEX_NETNS_TEST=1 go test ./egressfw/ -run TestNetnsEgress -v -count=1
//
// Needs unshare (util-linux, with --map-auto and a /etc/subuid range for the
// user), setpriv, ip (iproute2) and nft, and a kernel that allows unprivileged
// user namespaces. Without ARTEX_NETNS_TEST=1, or when the namespace cannot be
// created, the test skips.
//
// The test binary re-executes itself under `unshare -rn --map-auto`; inside,
// it is root of a fresh user namespace with a sub-uid range mapped, so it can
// configure lo, run nft and switch to the task uids with setpriv. Targets are
// extra addresses on lo; listeners run as the namespace's root (the server).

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
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	envNetns      = "ARTEX_NETNS_TEST"
	envNetnsInner = "ARTEX_NETNS_INNER"
	envNetnsBin   = "ARTEX_NETNS_BIN"
	envHelperMode = "ARTEX_NETNS_HELPER"
	envHelperAddr = "ARTEX_NETNS_ADDR"
	innerMarker   = "NETNS-INNER-STARTED"
)

const (
	uidA     = 2001 // task A
	uidB     = 2002 // task B
	uidC     = 2003 // policed, no chain (allocated, not yet installed)
	uidOut   = 3001 // outside the policed range
	proxyTCP = "127.0.0.1:18080"
	otherLo  = "127.0.0.1:19999" // another loopback listener: a task's own server, the API
	stubUDP  = "127.0.0.1:15353"
	tgtA     = "10.200.0.1"  // A: whole host
	tgtB     = "10.200.0.2"  // B: whole host
	tgtNone  = "10.200.0.3"  // nobody
	tgtPort  = "10.200.0.4"  // A: tcp/9443 only
	resolver = "10.203.0.53" // the configured resolver
	tgtA6    = "fd00:200::1" // A: whole host, IPv6
	tgtB6    = "fd00:200::2" // B: tcp/9000, IPv6
)

// TestNetnsHelper is the client the namespace test runs as each uid.
func TestNetnsHelper(t *testing.T) {
	mode := os.Getenv(envHelperMode)
	if mode == "" {
		t.Skip("helper process only")
	}
	addr := os.Getenv(envHelperAddr)
	switch mode {
	case "tcp":
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			fmt.Println("DENIED", err)
			os.Exit(3)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			fmt.Println("DENIED read", err)
			os.Exit(3)
		}
		fmt.Print("REPLY ", line)
	case "udp":
		c, err := net.Dial("udp", addr)
		if err != nil {
			fmt.Println("DENIED", err)
			os.Exit(3)
		}
		_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := c.Write([]byte("q")); err != nil {
			fmt.Println("DENIED write", err)
			os.Exit(3)
		}
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil {
			fmt.Println("DENIED read", err)
			os.Exit(3)
		}
		fmt.Printf("REPLY %s\n", buf[:n])
	}
	os.Exit(0)
}

func TestNetnsEgress(t *testing.T) {
	if os.Getenv(envNetns) != "1" {
		t.Skip("set ARTEX_NETNS_TEST=1 to run the network namespace integration test")
	}
	if os.Getenv(envNetnsInner) == "1" {
		runInner(t)
		return
	}
	for _, tool := range []string{"unshare", "setpriv", "ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found: %v", tool, err)
		}
	}
	// The binary must be executable by the task uids, which cannot traverse
	// the go build cache.
	dir, err := os.MkdirTemp("", "egressfw-netns-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "egressfw.test")
	if err := copyFile(os.Args[0], bin); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("unshare", "-rn", "--map-auto", bin, "-test.run", "^TestNetnsEgress$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), envNetns+"=1", envNetnsInner+"=1", envNetnsBin+"="+bin)
	out, err := cmd.CombinedOutput()
	t.Logf("namespace run:\n%s", out)
	if err != nil {
		if !strings.Contains(string(out), innerMarker) {
			t.Skipf("cannot create the user+net namespace here: %v", err)
		}
		t.Fatalf("namespace run failed: %v", err)
	}
	if !strings.Contains(string(out), "--- PASS: TestNetnsEgress") {
		t.Fatal("inner test did not pass")
	}
}

func copyFile(src, dst string) error {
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

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
}

// serveTCP answers every connection with "ok <addr> uid=<client socket owner>".
func serveTCP(t *testing.T, addr string) {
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
			if uid, err := SocketOwner(peer, local); err == nil {
				owner = strconv.FormatUint(uint64(uid), 10)
			}
			fmt.Fprintf(c, "ok %s uid=%s\n", addr, owner)
			c.Close()
		}
	}()
}

func serveUDP(t *testing.T, addr, answer string) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 64)
		for {
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo([]byte(answer), from)
		}
	}()
}

type probe struct {
	uid   int // -1: the namespace root (the server)
	mode  string
	addr  string
	allow bool
	reply string // substring the reply must hold when allowed
}

func (p probe) String() string {
	who := "root"
	if p.uid >= 0 {
		who = "uid " + strconv.Itoa(p.uid)
	}
	verdict := "denied"
	if p.allow {
		verdict = "allowed"
	}
	return fmt.Sprintf("%s %s %s %s", who, p.mode, p.addr, verdict)
}

func check(t *testing.T, probes ...probe) {
	t.Helper()
	bin := os.Getenv(envNetnsBin)
	for _, p := range probes {
		args := []string{"-test.run", "^TestNetnsHelper$"}
		var cmd *exec.Cmd
		if p.uid < 0 {
			cmd = exec.Command(bin, args...)
		} else {
			id := strconv.Itoa(p.uid)
			cmd = exec.Command("setpriv", append([]string{"--reuid", id, "--regid", id, "--clear-groups", "--", bin}, args...)...)
		}
		cmd.Env = []string{"PATH=/usr/bin:/bin", envHelperMode + "=" + p.mode, envHelperAddr + "=" + p.addr}
		out, err := cmd.CombinedOutput()
		got := err == nil
		switch {
		case got != p.allow:
			t.Errorf("FAIL %s: got allowed=%v: %s", p, got, strings.TrimSpace(string(out)))
		case got && !strings.Contains(string(out), p.reply):
			t.Errorf("FAIL %s: reply %q lacks %q", p, strings.TrimSpace(string(out)), p.reply)
		default:
			t.Logf("ok   %s (%s)", p, strings.TrimSpace(firstLine(string(out))))
		}
	}
}

func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "REPLY") || strings.HasPrefix(l, "DENIED") {
			return l
		}
	}
	return s
}

func hp(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }

func runInner(t *testing.T) {
	fmt.Println(innerMarker)
	ctx := context.Background()
	run(t, "ip", "link", "set", "lo", "up")
	for _, a := range []string{tgtA, tgtB, tgtNone, tgtPort, resolver} {
		run(t, "ip", "addr", "add", a+"/32", "dev", "lo")
	}
	for _, a := range []string{tgtA6, tgtB6} {
		run(t, "ip", "-6", "addr", "add", a+"/128", "dev", "lo", "nodad")
	}
	for _, a := range []string{proxyTCP, otherLo, hp(tgtA, 9000), hp(tgtB, 9000), hp(tgtNone, 9000), hp(tgtPort, 9443), hp(tgtPort, 9444), hp(tgtA6, 9000), hp(tgtB6, 9000)} {
		serveTCP(t, a)
	}
	serveUDP(t, hp(resolver, 53), "resolver")
	serveUDP(t, hp(tgtNone, 53), "rogue-resolver")
	serveUDP(t, hp(tgtNone, 5353), "not-dns")
	serveUDP(t, stubUDP, "stub")

	cfg := Config{
		Table:    "artex_egress",
		Policed:  []UIDRange{{2000, 2999}},
		LocalTCP: []netip.AddrPort{netip.MustParseAddrPort(proxyTCP)},
		DNS:      DNS{Mode: DNSResolvers, Resolvers: []netip.AddrPort{netip.MustParseAddrPort(hp(resolver, 53))}},
	}
	tasks := []Task{
		{UID: uidA, Allow: []Allow{
			{Prefix: netip.MustParsePrefix(tgtA + "/32")},
			{Prefix: netip.MustParsePrefix(tgtPort + "/32"), Proto: ProtoTCP, Port: 9443},
			{Prefix: netip.MustParsePrefix(tgtA6 + "/128")},
		}},
		{UID: uidB, Allow: []Allow{
			{Prefix: netip.MustParsePrefix(tgtB + "/32")},
			{Prefix: netip.MustParsePrefix(tgtB6 + "/128"), Proto: ProtoTCP, Port: 9000},
		}},
	}
	apply := func(script string) {
		t.Helper()
		if err := Apply(ctx, script, true); err != nil {
			t.Fatalf("nft -c: %v\n%s", err, script)
		}
		if err := Apply(ctx, script, false); err != nil {
			t.Fatalf("nft: %v\n%s", err, script)
		}
	}
	rs, err := Render(cfg, tasks)
	if err != nil {
		t.Fatal(err)
	}
	apply(rs)
	apply(rs) // a full render applies over itself

	t.Log("== full ruleset, resolver DNS mode")
	check(t,
		probe{uidA, "tcp", hp(tgtA, 9000), true, "uid=2001"},
		probe{uidA, "tcp", proxyTCP, true, "uid=2001"}, // the proxy learns the task from the kernel
		probe{uidA, "tcp", hp(tgtNone, 9000), false, ""},
		probe{uidA, "tcp", hp(tgtB, 9000), false, ""}, // B's target
		probe{uidA, "tcp", hp(tgtPort, 9443), true, ""},
		probe{uidA, "tcp", hp(tgtPort, 9444), false, ""}, // port pin only
		probe{uidA, "tcp", otherLo, false, ""},           // loopback outside the listener set
		probe{uidA, "udp", hp(resolver, 53), true, "resolver"},
		probe{uidA, "udp", hp(tgtNone, 53), false, ""}, // port 53 elsewhere is not DNS
		probe{uidB, "tcp", hp(tgtB, 9000), true, "uid=2002"},
		probe{uidB, "tcp", hp(tgtA, 9000), false, ""}, // A's target
		probe{uidB, "tcp", hp(tgtPort, 9443), false, ""},
		probe{uidB, "tcp", proxyTCP, true, "uid=2002"},
		probe{uidA, "tcp", hp(tgtA6, 9000), true, "uid=2001"}, // IPv6
		probe{uidA, "tcp", hp(tgtB6, 9000), false, ""},
		probe{uidB, "tcp", hp(tgtB6, 9000), true, "uid=2002"},
		probe{uidB, "tcp", hp(tgtA6, 9000), false, ""},
		probe{uidC, "tcp", hp(tgtA, 9000), false, ""}, // policed uid without a chain: closed
		probe{uidC, "tcp", proxyTCP, true, "uid=2003"},
		probe{-1, "tcp", hp(tgtNone, 9000), true, "uid=0"},        // the server is not policed
		probe{uidOut, "tcp", hp(tgtNone, 9000), true, "uid=3001"}, // outside the policed range
	)

	t.Log("== incremental: approve a target for A")
	up, err := RenderTaskUpdate(cfg, Task{UID: uidA, Allow: append(tasks[0].Allow, Allow{Prefix: netip.MustParsePrefix(tgtNone + "/32")})})
	if err != nil {
		t.Fatal(err)
	}
	apply(up)
	check(t,
		probe{uidA, "tcp", hp(tgtNone, 9000), true, ""},
		probe{uidA, "tcp", hp(tgtA, 9000), true, ""},
		probe{uidB, "tcp", hp(tgtNone, 9000), false, ""},
	)

	t.Log("== incremental: install C, then remove A")
	upC, err := RenderTaskUpdate(cfg, Task{UID: uidC, Allow: []Allow{{Prefix: netip.MustParsePrefix(tgtA + "/32")}}})
	if err != nil {
		t.Fatal(err)
	}
	apply(upC)
	rm, err := RenderTaskRemove(cfg, uidA)
	if err != nil {
		t.Fatal(err)
	}
	apply(rm)
	apply(rm) // idempotent
	check(t,
		probe{uidC, "tcp", hp(tgtA, 9000), true, "uid=2003"},
		probe{uidA, "tcp", hp(tgtA, 9000), false, ""}, // removed: closed again
		probe{uidA, "tcp", proxyTCP, true, "uid=2001"},
		probe{uidB, "tcp", hp(tgtB, 9000), true, ""},
	)

	t.Log("== full ruleset, DNS redirect mode")
	cfg.DNS = DNS{Mode: DNSRedirect, Stub4: netip.MustParseAddrPort(stubUDP)}
	rs, err = Render(cfg, tasks)
	if err != nil {
		t.Fatal(err)
	}
	apply(rs)
	check(t,
		probe{uidA, "udp", hp(resolver, 53), true, "stub"}, // every port-53 packet lands on the stub
		probe{uidA, "udp", hp(tgtNone, 53), true, "stub"},
		probe{uidB, "udp", hp(tgtNone, 53), true, "stub"},
		probe{uidA, "udp", hp(tgtNone, 5353), false, ""},
		probe{-1, "udp", hp(resolver, 53), true, "resolver"}, // the server is not redirected
		probe{uidA, "tcp", hp(tgtA, 9000), true, ""},
	)

	t.Log("== audit mode: logs, confines nothing")
	cfg.Audit, cfg.LogPrefix = true, "artex-egress "
	rs, err = Render(cfg, tasks)
	if err != nil {
		t.Fatal(err)
	}
	apply(rs)
	check(t,
		probe{uidA, "tcp", hp(tgtNone, 9000), true, "uid=2001"},
		probe{uidB, "tcp", otherLo, true, "uid=2002"},
	)
}
