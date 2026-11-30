package server

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/egressfw"
	"github.com/Autumn-27/artex/execid"
)

// TestFirewallWanted: only the per-task layout in audit or on installs the
// firewall; every other combination (the revert paths of design 5.11) removes
// a leftover table.
func TestFirewallWanted(t *testing.T) {
	for _, c := range []struct {
		perTask bool
		mode    execid.Mode
		want    bool
	}{
		{true, execid.ModeOn, true},
		{true, execid.ModeAudit, true},
		{true, execid.ModeOff, false},
		{false, execid.ModeOff, false},
		{false, execid.ModeAudit, false}, // migration deferred
		{false, execid.ModeOn, false},
	} {
		if got := firewallWanted(c.perTask, c.mode); got != c.want {
			t.Errorf("perTask=%v mode=%s: got %v, want %v", c.perTask, c.mode, got, c.want)
		}
	}
}

type fakeStale struct {
	state      egressfw.State
	inspectErr error
	applyErr   error
	noNft      bool
	cap        *bool // nil: CapEff unknown
	scripts    []string
}

func (f *fakeStale) ops() staleOps {
	return staleOps{
		inspect: func(context.Context, string) (egressfw.State, error) { return f.state, f.inspectErr },
		apply: func(_ context.Context, s string) error {
			f.scripts = append(f.scripts, s)
			return f.applyErr
		},
		haveNft: func() bool { return !f.noNft },
		netAdmin: func() (bool, error) {
			if f.cap == nil {
				return false, errors.New("unknown")
			}
			return *f.cap, nil
		},
	}
}

func captureStaleLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&b)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return &b
}

func TestRemoveStaleFirewall(t *testing.T) {
	ctx := context.Background()
	full := egressfw.State{
		Chains: map[string]int{"output": 6, "policed": 4, "dns_redirect": 2, "t20001": 3},
		Sets:   map[string]int{"relay_own4": 1, "relay_port4": 1, "dns_rate": 0},
	}
	t.Run("present: deleted and logged", func(t *testing.T) {
		b := captureStaleLog(t)
		f := &fakeStale{state: full}
		removeStaleFirewall(ctx, staleFirewallWhy(false, execid.ModeOff), execid.ModeOff, f.ops())
		if len(f.scripts) != 1 || f.scripts[0] != "delete table inet "+firewallTable+"\n" {
			t.Fatalf("scripts %q", f.scripts)
		}
		for _, w := range []string{"layout is shared", "removed", "dns_redirect", "relay_own4=1"} {
			if !strings.Contains(b.String(), w) {
				t.Errorf("log lacks %q: %s", w, b)
			}
		}
	})
	t.Run("absent: nothing done, nothing logged", func(t *testing.T) {
		b := captureStaleLog(t)
		f := &fakeStale{inspectErr: egressfw.ErrTableAbsent}
		removeStaleFirewall(ctx, "x", execid.ModeOff, f.ops())
		if len(f.scripts) != 0 || b.Len() != 0 {
			t.Fatalf("scripts %q, log %q", f.scripts, b)
		}
	})
	t.Run("no nft: nothing to remove", func(t *testing.T) {
		f := &fakeStale{noNft: true, state: full}
		removeStaleFirewall(ctx, "x", execid.ModeOff, f.ops())
		if len(f.scripts) != 0 {
			t.Fatalf("scripts %q", f.scripts)
		}
	})
	t.Run("listing fails: idempotent delete still tried", func(t *testing.T) {
		b := captureStaleLog(t)
		f := &fakeStale{inspectErr: errors.New("parse the nft listing: bad")}
		removeStaleFirewall(ctx, "task isolation is off", execid.ModeOff, f.ops())
		want := "table inet " + firewallTable + " {}\ndelete table inet " + firewallTable + "\n"
		if len(f.scripts) != 1 || f.scripts[0] != want {
			t.Fatalf("scripts %q", f.scripts)
		}
		if !strings.Contains(b.String(), "removed if present") {
			t.Errorf("log: %s", b)
		}
	})
	t.Run("delete fails: ALERT", func(t *testing.T) {
		for _, inspectErr := range []error{nil, errors.New("Operation not permitted")} {
			b := captureStaleLog(t)
			yes := true
			f := &fakeStale{state: full, inspectErr: inspectErr, applyErr: errors.New("Operation not permitted"), cap: &yes}
			removeStaleFirewall(ctx, "task isolation is off", execid.ModeOff, f.ops())
			if !strings.Contains(b.String(), "ALERT") {
				t.Errorf("inspect err %v: log lacks ALERT: %s", inspectErr, b)
			}
		}
	})
}

// TestRemoveStaleFirewallSeverity: only the flag off without NET_ADMIN (an
// older compose) is a notice; audit without the capability, or a failure
// while the capability is held, stays an ALERT.
func TestRemoveStaleFirewallSeverity(t *testing.T) {
	ctx := context.Background()
	yes, no := true, false
	eperm := errors.New("nft -f -: exit status 1: Error: Could not process rule: Operation not permitted")
	for _, c := range []struct {
		name  string
		mode  execid.Mode
		f     fakeStale
		alert bool
	}{
		{"off, no cap (CapEff)", execid.ModeOff, fakeStale{inspectErr: eperm, applyErr: eperm, cap: &no}, false},
		{"off, CapEff unknown, EPERM", execid.ModeOff, fakeStale{inspectErr: eperm, applyErr: eperm}, false},
		{"off, CapEff unknown, other error", execid.ModeOff, fakeStale{inspectErr: errors.New("bad listing"), applyErr: errors.New("syntax error")}, true},
		{"audit, no cap", execid.ModeAudit, fakeStale{inspectErr: eperm, applyErr: eperm, cap: &no}, true},
		{"off, cap, delete fails", execid.ModeOff, fakeStale{state: egressfw.State{Chains: map[string]int{"output": 1}}, applyErr: errors.New("Device or resource busy"), cap: &yes}, true},
		{"off, cap, EPERM anyway", execid.ModeOff, fakeStale{inspectErr: eperm, applyErr: eperm, cap: &yes}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := captureStaleLog(t)
			f := c.f
			removeStaleFirewall(ctx, "why", c.mode, f.ops())
			alert, notice := strings.Contains(b.String(), "ALERT"), strings.Contains(b.String(), "notice:")
			if alert != c.alert || notice == c.alert {
				t.Fatalf("alert=%v notice=%v, want alert=%v: %s", alert, notice, c.alert, b)
			}
		})
	}
}

func TestProcNetAdmin(t *testing.T) {
	dir := t.TempDir()
	write := func(capEff string) string {
		p := dir + "/status"
		if err := os.WriteFile(p, []byte("Name:\tartex\nCapEff:\t"+capEff+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if has, err := procNetAdmin(write("0000000000001000")); err != nil || !has {
		t.Fatalf("NET_ADMIN bit set: %v %v", has, err)
	}
	if has, err := procNetAdmin(write("00000000a80425fb")); err != nil || has {
		t.Fatalf("docker default caps (no NET_ADMIN): %v %v", has, err)
	}
	if _, err := procNetAdmin(write("zz")); err == nil {
		t.Fatal("bad CapEff accepted")
	}
	if _, err := procNetAdmin(dir + "/missing"); err == nil {
		t.Fatal("missing file accepted")
	}
}
