//go:build linux

package server

// Kernel test of the revert paths (design 5.11, P4a): a table installed by a
// per-task start, with every piece of state the firewall adds (filter chains,
// the DNS redirect and its rate set, a SOCKS5 relay binding, the ct mark
// rule), is removed by the next start when the layout is shared or the flag
// is off, and the server's own traffic works throughout.
//
//	go test -c -o /tmp/artex-p4a-bin/server.test ./server
//	cd server && ARTEX_NETNS_TEST=1 /tmp/artex-p4a-bin/server.test \
//	    -test.run '^TestFirewallRevertNetns$' -test.v -test.count=1

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egressfw"
	"github.com/Autumn-27/artex/execid"
)

func TestFirewallRevertNetns(t *testing.T) {
	if os.Getenv(envFwNetns) != "1" {
		t.Skip("set ARTEX_NETNS_TEST=1 to run the network namespace integration test")
	}
	if os.Getenv(envFwNetnsInner) == "1" {
		fwRevertInner(t)
		return
	}
	for _, tool := range []string{"unshare", "setpriv", "ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found: %v", tool, err)
		}
	}
	dir, err := os.MkdirTemp("", "artex-fwrev-")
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
	cmd := exec.Command("unshare", "-r", "--map-auto", "-n", bin, "-test.run", "^TestFirewallRevertNetns$", "-test.v", "-test.count=1")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, envFwNetns + "=1", envFwNetnsInner + "=1", envFwNetnsBin + "=" + bin}
	out, err := cmd.CombinedOutput()
	t.Logf("namespace run:\n%s", out)
	if err != nil {
		if !strings.Contains(string(out), fwInnerMarker) {
			t.Skipf("cannot create the user+net namespace here: %v", err)
		}
		t.Fatalf("namespace run failed: %v", err)
	}
	if !strings.Contains(string(out), "--- PASS: TestFirewallRevertNetns") {
		t.Fatal("inner test did not pass")
	}
}

func fwRevertInner(t *testing.T) {
	fmt.Println(fwInnerMarker)
	ctx := context.Background()
	fwnsRun(t, "ip", "link", "set", "lo", "up")
	fwnsRun(t, "ip", "addr", "add", fwnsUnpinned+"/32", "dev", "lo")
	for _, a := range []string{fwnsProxy, fwnsTarget(fwnsUnpinned)} {
		fwnsServe(t, a)
	}
	target := fwnsTarget(fwnsUnpinned)

	install := func(t *testing.T) {
		t.Helper()
		src := &fakePins{pins: map[pgdb.TargetScopeRef][]*pgdb.TargetPin{}}
		fw := newTaskFirewall(firewallOptions{
			Enforce:  true,
			Policed:  []egressfw.UIDRange{{First: 20000, Last: 29999}, {First: fwnsUntasked, Last: fwnsUntasked}},
			Untasked: fwnsUntasked,
			Locals: func() (tcp, udp []netip.AddrPort) {
				return []netip.AddrPort{netip.MustParseAddrPort(fwnsProxy)}, nil
			},
			DNSStub:    netip.MustParseAddrPort("127.0.0.1:15353"),
			Source:     src.source(),
			Backend:    nftBackend(),
			FailClosed: (&failClosedLog{}).hook,
		})
		if err := fw.reconcile(ctx, "start-up"); err != nil {
			t.Fatal(err)
		}
		release, err := firewallRelayGuard{fw: fw}.RelayPortOpened(fwnsUIDA, netip.MustParseAddrPort("127.0.0.1:18555"))
		if err != nil {
			t.Fatalf("relay binding: %v", err)
		}
		_ = release // left installed on purpose: the revert must remove it
		listing := fwnsList(t)
		// No task chain here, so no ct mark rule (it opens each task chain).
		for _, w := range []string{"dns_redirect", "relay_own4", "dns_rate", "policed"} {
			if !strings.Contains(listing, w) {
				t.Fatalf("installed table lacks %q:\n%s", w, listing)
			}
		}
		fwnsCheck(t, fwnsProbe{uid: fwnsUIDA, addr: target, allow: false})
		fwRevertServerDial(t, target)
	}
	gone := func(t *testing.T) {
		t.Helper()
		out := fwnsRun(t, "nft", "list", "tables")
		if strings.Contains(out, firewallTable) {
			t.Fatalf("table still present after the revert start:\n%s\n%s", out, fwnsList(t))
		}
		// Nothing confines the task uid any more (no filter, no redirect).
		fwnsCheck(t, fwnsProbe{uid: fwnsUIDA, addr: target, allow: true, reply: "ok"})
		fwRevertServerDial(t, target)
	}

	cases := []struct {
		name string
		m    *Manager
	}{
		{"shared layout, off", &Manager{}},
		{"shared layout, migration deferred (audit)", &Manager{identities: &taskIdentities{iso: TaskIsolation{Mode: execid.ModeAudit, Layout: execid.LayoutShared}}}},
		{"per-task layout, off", &Manager{identities: &taskIdentities{iso: TaskIsolation{Mode: execid.ModeOff, Layout: execid.LayoutPerTask}, layout: &taskLayout{}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			install(t)
			StartTaskFirewall(ctx, c.m, ExecPrivilege{})
			gone(t)
			// Idempotent: a second revert start with nothing to remove.
			StartTaskFirewall(ctx, c.m, ExecPrivilege{})
			gone(t)
		})
	}
}

// fwRevertServerDial: the server (uid 0) reaches addr directly.
func fwRevertServerDial(t *testing.T, addr string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, fwnsConnectLimit)
	if err != nil {
		t.Fatalf("the server's own connection to %s failed: %v", addr, err)
	}
	c.Close()
}
