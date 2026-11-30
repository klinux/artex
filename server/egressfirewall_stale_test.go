package server

import (
	"bytes"
	"context"
	"errors"
	"log"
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
		removeStaleFirewall(ctx, staleFirewallWhy(false, execid.ModeOff), f.ops())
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
		removeStaleFirewall(ctx, "x", f.ops())
		if len(f.scripts) != 0 || b.Len() != 0 {
			t.Fatalf("scripts %q, log %q", f.scripts, b)
		}
	})
	t.Run("no nft: nothing to remove", func(t *testing.T) {
		f := &fakeStale{noNft: true, state: full}
		removeStaleFirewall(ctx, "x", f.ops())
		if len(f.scripts) != 0 {
			t.Fatalf("scripts %q", f.scripts)
		}
	})
	t.Run("listing fails: idempotent delete still tried", func(t *testing.T) {
		b := captureStaleLog(t)
		f := &fakeStale{inspectErr: errors.New("parse the nft listing: bad")}
		removeStaleFirewall(ctx, "task isolation is off", f.ops())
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
			f := &fakeStale{state: full, inspectErr: inspectErr, applyErr: errors.New("Operation not permitted")}
			removeStaleFirewall(ctx, "task isolation is off", f.ops())
			if !strings.Contains(b.String(), "ALERT") {
				t.Errorf("inspect err %v: log lacks ALERT: %s", inspectErr, b)
			}
		}
	})
}
