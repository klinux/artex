package server

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// firewallReleaseManager is releaseTestManager with a firewall over a fake
// kernel and the real database source.
func firewallReleaseManager(t *testing.T, rng string) (*Manager, *fakeSteps, *fakeKernel, db.TargetScopeRef, db.TargetScopeRef) {
	t.Helper()
	m, f, task, conv := releaseTestManager(t, rng)
	fw, k, _, _ := testFirewall(t, true)
	fw.o.Source = m.firewallSource()
	fw.o.FailClosed = nil
	m.firewall = fw
	if err := fw.reconcile(context.Background(), "start-up"); err != nil {
		t.Fatal(err)
	}
	return m, f, k, task, conv
}

// The allocation installs the uid's chain before its first process; the
// release removes it before the reap; a uid whose chain cannot be removed is
// still reaped, and quarantined with the network step.
func TestFirewallAllocationAndRelease(t *testing.T) {
	m, f, k, task, conv := firewallReleaseManager(t, "23200-23209")
	ctx := context.Background()
	uid := mustEnsure(t, m, task)
	if _, ok := m.firewall.tasks[uid]; !ok {
		t.Fatalf("uid %d has no chain after its allocation", uid)
	}
	if !strings.Contains(k.last(), "dispatch { "+uidName(uid)+" : jump t"+uidName(uid)+" }") {
		t.Fatalf("install:\n%s", k.last())
	}
	// TaskIdentity (every spawn site) is refused for a uid that failed closed.
	if _, ok := m.TaskIdentity(task); !ok {
		t.Fatal("TaskIdentity of an installed uid")
	}
	m.firewall.mu.Lock()
	m.firewall.failed[uid] = "test"
	m.firewall.mu.Unlock()
	if _, ok := m.TaskIdentity(task); ok {
		t.Fatal("TaskIdentity must refuse a uid that failed closed")
	}
	m.firewall.mu.Lock()
	delete(m.firewall.failed, uid)
	m.firewall.mu.Unlock()

	if err := m.releaseScopeIdentity(ctx, task, "task deleted", nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.firewall.tasks[uid]; ok {
		t.Fatal("the released uid still has a chain")
	}
	if got := f.ranSteps(); got != "reap,ipc,files,record" {
		t.Fatalf("steps %s", got)
	}

	// The conversation's chain cannot be removed: reaped anyway, quarantined.
	cuid := mustEnsure(t, m, conv)
	k.fail = func(s string) bool { return strings.Contains(s, "delete chain inet artex_egress t"+uidName(cuid)) }
	f.mu.Lock()
	f.ran = nil
	f.mu.Unlock()
	if err := m.releaseScopeIdentity(ctx, conv, "conversation deleted", nil); err == nil {
		t.Fatal("expected the release to fail")
	}
	if got := f.ranSteps(); got != "reap" {
		t.Fatalf("a uid whose chain stays must still be reaped, ran %q", got)
	}
	if r := identityRow(t, m, cuid); r.State != db.ExecIdentityQuarantined || !strings.HasPrefix(r.Reason, releaseStepNetwork+": ") {
		t.Fatalf("row %+v", r)
	}
	// The retry (start-up, or the operator) completes it once nft works.
	k.fail = nil
	if err := m.retryQuarantinedIdentity(ctx, cuid, "test", nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.firewall.tasks[cuid]; ok {
		t.Fatal("chain left after the retry")
	}
	if r := identityRow(t, m, cuid); r.State != db.ExecIdentityReleased {
		t.Fatalf("row %+v", r)
	}
}

// In `on`, a scope whose chain cannot be installed does not start.
func TestFirewallAllocationFailureRefusesTheScope(t *testing.T) {
	m, _, k, task, _ := firewallReleaseManager(t, "23210-23219")
	k.fail = func(string) bool { return true }
	if _, _, err := m.EnsureTaskIdentity(context.Background(), task); err == nil || !strings.Contains(err.Error(), "cannot start") {
		t.Fatalf("EnsureTaskIdentity: %v", err)
	}
	k.fail = nil
	if _, _, err := m.EnsureTaskIdentity(context.Background(), task); err != nil {
		t.Fatalf("once nft works the scope starts: %v", err)
	}
}

// The start-up reconciliation renders the active uids from the database with
// their active pins, and a pin approval or revocation stored in the database
// reaches the sets through the P2c hooks.
func TestFirewallFeedsPinsFromTheDatabase(t *testing.T) {
	m, _, k, task, _ := firewallReleaseManager(t, "23220-23229")
	ctx := context.Background()
	uid := mustEnsure(t, m, task)
	tx, err := m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var pinID int64
	if err := tx.QueryRow(`INSERT INTO target_pins(task_id, host, port, version, pinned_ips, resolver, resolved_at, decided_by)
VALUES ($1, 'fw.example', 0, 1, ARRAY['203.0.113.77'], 'test', now(), 'test') RETURNING id`, task.TaskID).Scan(&pinID); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	pins, err := m.pg.ListTargetPins(task)
	if err != nil || len(pins) != 1 {
		t.Fatalf("pins %v %v", pins, err)
	}
	m.pinChangedFlows(pins[0])
	if !strings.Contains(k.last(), "add element inet artex_egress t"+uidName(uid)+"_any4 { 203.0.113.77 }") {
		t.Fatalf("approval:\n%s", k.last())
	}
	if err := m.firewall.reconcile(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(k.last(), "203.0.113.77") {
		t.Fatal("the reconciliation lost the pin")
	}
	revoked, err := m.pg.RevokeTargetPin(task, pinID)
	if err != nil {
		t.Fatal(err)
	}
	m.revokePinFlows(task, revoked)
	if last := k.last(); strings.Contains(last, "203.0.113.77") || !strings.Contains(last, "flush set inet artex_egress t"+uidName(uid)+"_any4") {
		t.Fatalf("revocation:\n%s", last)
	}
}
