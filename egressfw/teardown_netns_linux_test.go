//go:build linux

package egressfw

// Kernel test of ProbeTeardown, FlushConntrack, DestroySockets and the
// sweep (SweepSockets, SweepConntrack), in a user + network
// namespace (root of it):
//
//	ARTEX_NETNS_TEST=1 go test ./egressfw/ -run TestNetnsTeardown -v -count=1
//
// Sockets here are the namespace root's (uid 0), so the ct mark is set by
// destination (77 for the revoked one, 78 for the kept one) rather than from
// the socket uid; the server's netns test covers the per-uid mark with task
// uids.

import (
	"bufio"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

const envTeardownInner = "ARTEX_TDNS_INNER"

func TestNetnsTeardown(t *testing.T) {
	if os.Getenv(envNetns) != "1" {
		t.Skip("set ARTEX_NETNS_TEST=1 to run the network namespace integration test")
	}
	if os.Getenv(envTeardownInner) == "1" {
		teardownInner(t)
		return
	}
	for _, tool := range []string{"unshare", "ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found: %v", tool, err)
		}
	}
	cmd := exec.Command("unshare", "-rn", os.Args[0], "-test.run", "^TestNetnsTeardown$", "-test.v", "-test.count=1")
	cmd.Env = []string{"PATH=/usr/bin:/bin", envNetns + "=1", envTeardownInner + "=1"}
	out, err := cmd.CombinedOutput()
	t.Logf("namespace run:\n%s", out)
	if err != nil {
		if !strings.Contains(string(out), "TDNS-INNER") {
			t.Skipf("cannot create the user+net namespace here: %v", err)
		}
		t.Fatalf("namespace run failed: %v", err)
	}
	if !strings.Contains(string(out), "--- PASS: TestNetnsTeardown") {
		t.Fatal("inner test did not pass")
	}
}

func teardownInner(t *testing.T) {
	t.Log("TDNS-INNER")
	run(t, "ip", "link", "set", "lo", "up")
	const revoked, kept = "10.220.0.1", "10.220.0.2"
	for _, a := range []string{revoked, kept} {
		run(t, "ip", "addr", "add", a+"/32", "dev", "lo")
	}
	script := `table inet tdns {
	chain output {
		type filter hook output priority filter; policy accept;
		ip daddr ` + revoked + ` ct state new ct mark set 77
		ip daddr ` + kept + ` ct state new ct mark set 78
	}
}
`
	nft := exec.Command("nft", "-f", "-")
	nft.Stdin = strings.NewReader(script)
	if out, err := nft.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v\n%s", err, out)
	}
	echo := func(addr string) {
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
					r := bufio.NewReader(c)
					for {
						l, err := r.ReadString('\n')
						if err != nil {
							return
						}
						if _, err := c.Write([]byte(l)); err != nil {
							return
						}
					}
				}()
			}
		}()
	}
	echo(revoked + ":9100")
	echo(kept + ":9100")
	dial := func(addr string) (net.Conn, *bufio.Reader) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c, bufio.NewReader(c)
	}
	roundTrip := func(c net.Conn, r *bufio.Reader) error {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("ping\n")); err != nil {
			return err
		}
		l, err := r.ReadString('\n')
		if err == nil && l != "ping\n" {
			err = errors.New("bad echo " + l)
		}
		return err
	}
	t.Log("== probe: ctnetlink and SOCK_DESTROY work here")
	if err := ProbeTeardown(); err != nil {
		t.Fatalf("ProbeTeardown: %v", err)
	}
	cr, rr := dial(revoked + ":9100")
	ck, rk := dial(kept + ":9100")
	for _, p := range []struct {
		c net.Conn
		r *bufio.Reader
	}{{cr, rr}, {ck, rk}} {
		if err := roundTrip(p.c, p.r); err != nil {
			t.Fatal(err)
		}
	}

	t.Log("== conntrack: the revoked destination's entries go, the kept one's stay")
	f := FlowFilter{UID: 77, Removed: []Allow{{Prefix: netip.MustParsePrefix(revoked + "/32")}}}
	n, err := FlushConntrack(f)
	if err != nil || n != 1 {
		t.Fatalf("FlushConntrack: %d deleted, %v", n, err)
	}
	if n, err := FlushConntrack(f); err != nil || n != 0 {
		t.Fatalf("second FlushConntrack: %d deleted, %v (want 0, idempotent)", n, err)
	}
	keptF := FlowFilter{UID: 78, Removed: []Allow{{Prefix: netip.MustParsePrefix(kept + "/32")}},
		Keep: []Allow{{Prefix: netip.MustParsePrefix(kept + "/32")}}}
	if n, err := FlushConntrack(keptF); err != nil || n != 0 {
		t.Fatalf("a kept destination is never flushed: %d, %v", n, err)
	}

	t.Log("== SOCK_DESTROY: the socket to the revoked destination dies, the other lives")
	d := FlowFilter{UID: 0, Removed: []Allow{{Prefix: netip.MustParsePrefix(revoked + "/32"), Proto: ProtoTCP, Port: 9100}}}
	n, err = DestroySockets(d)
	if errors.Is(err, ErrDestroyUnsupported) {
		t.Skipf("kernel without SOCK_DESTROY: %v", err)
	}
	if err != nil || n != 1 {
		t.Fatalf("DestroySockets: %d destroyed, %v (want the client socket only; the server's accepted one has the peer port)", n, err)
	}
	if err := roundTrip(cr, rr); err == nil {
		t.Fatal("the destroyed socket still works")
	} else if !errors.Is(err, syscall.ECONNABORTED) {
		t.Logf("destroyed socket error: %v", err)
	}
	if err := roundTrip(ck, rk); err != nil {
		t.Fatalf("the kept connection broke: %v", err)
	}

	t.Log("== sweep: every flow of a policed uid not kept goes, the kept ones stay")
	cr2, rr2 := dial(revoked + ":9100")
	if err := roundTrip(cr2, rr2); err != nil {
		t.Fatal(err)
	}
	sw := Sweep{
		Policed: func(uid uint32) bool { return uid == 0 || uid == 77 || uid == 78 },
		Keep: func(uint32) []Allow {
			return []Allow{{Prefix: netip.MustParsePrefix(kept + "/32")}}
		},
	}
	n, err = SweepSockets(sw)
	// Both ends of each connection are root's here (on lo the client's
	// source address is the destination's): the revoked connection's two
	// sockets are selected, the kept connection's two are covered by Keep.
	if err != nil || n < 1 {
		t.Fatalf("SweepSockets: %d destroyed, %v", n, err)
	}
	if err := roundTrip(cr2, rr2); err == nil {
		t.Fatal("a flow the sweep does not keep survived")
	}
	if err := roundTrip(ck, rk); err != nil {
		t.Fatalf("a kept flow did not survive the sweep: %v", err)
	}
	if n, err := SweepConntrack(sw); err != nil || n < 1 {
		t.Fatalf("SweepConntrack: %d deleted, %v (the revoked flow's entry, mark 77)", n, err)
	}
	if n, err := FlushConntrack(FlowFilter{UID: 78, Removed: []Allow{{Prefix: netip.MustParsePrefix(kept + "/32")}}}); err != nil || n != 1 {
		t.Fatalf("the kept flow's entry must have survived the sweep: %d, %v", n, err)
	}
}
