package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/execid"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

// ownerByPort is a fake SocketOwner: the client port names the uid, port 1
// fails.
func ownerByPort(peer, _ netip.AddrPort) (uint32, error) {
	if peer.Port() == 1 {
		return 0, errors.New("sock_diag: no answer")
	}
	return uint32(peer.Port()), nil
}

func peerOf(uid uint32) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(uid))
}

var listenerAddr = netip.MustParseAddrPort("127.0.0.1:8788")

// The attributor maps only active identities to a scope, and fails closed on
// everything else.
func TestTaskAttributorClassifies(t *testing.T) {
	m := isolationTestManager(t)
	ctx := context.Background()
	iso, err := ResolveTaskIsolation(ctx, m.pg, TaskIsolationOptions{Mode: "audit", UIDRange: "23100-23103", Priv: testExecPriv, Epoch: "attr-e1"})
	if err != nil {
		t.Fatal(err)
	}
	m.SetTaskIsolation(iso)
	task, err := m.CreateTask("attribution", "map uid to scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if err := m.ensureTaskIdentity(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	taskScope := db.TargetScopeRef{TaskID: taskID}
	conv, err := m.pg.CreateConversation("agent", "attribution", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteConversation(conv.ID) }()
	if _, _, err := m.EnsureTaskIdentity(ctx, db.TargetScopeRef{ConversationID: conv.ID}); err != nil {
		t.Fatal(err)
	}

	a := &taskAttributor{ids: m.identities, legacy: testExecPriv.UID, rng: iso.Range, owner: ownerByPort}
	check := func(what string, port uint32, class traffic.OwnerClass, scope db.TargetScopeRef) traffic.Attribution {
		t.Helper()
		got := a.Attribute(peerOf(port), listenerAddr)
		if got.Class != class || got.Scope != scope {
			t.Fatalf("%s: %+v, want class %s scope %+v", what, got, class, scope)
		}
		return got
	}
	check("lookup error", 1, traffic.OwnerUnknown, db.TargetScopeRef{})
	check("legacy executor", testExecPriv.UID, traffic.OwnerUntasked, db.TargetScopeRef{})
	check("outside the range", 30000, traffic.OwnerUnattributed, db.TargetScopeRef{})
	check("task uid", 23100, traffic.OwnerTask, taskScope)
	check("conversation uid", 23101, traffic.OwnerTask, db.TargetScopeRef{ConversationID: conv.ID})
	if got := check("never allocated", 23102, traffic.OwnerUnattributed, db.TargetScopeRef{}); got.Reason != "no identity" {
		t.Fatalf("reason %q", got.Reason)
	}
	// A uid allocated after a negative answer is attributed at once.
	conv2, err := m.pg.CreateConversation("agent", "attribution 2", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteConversation(conv2.ID) }()
	if id, _, err := m.EnsureTaskIdentity(ctx, db.TargetScopeRef{ConversationID: conv2.ID}); err != nil || id.UID != 23102 {
		t.Fatalf("allocate: %+v %v", id, err)
	}
	check("fresh allocation", 23102, traffic.OwnerTask, db.TargetScopeRef{ConversationID: conv2.ID})

	// The audit dry run uses the live task's gate; a scope this server does
	// not hold is "unknown", never allowed.
	ev := traffic.ConnEvent{Kind: traffic.ConnConnect, Dest: "x.example:443", Attr: traffic.Attribution{Class: traffic.OwnerTask, UID: 23100, Scope: taskScope}}
	tk, ok := m.Task(task.ID)
	if !ok {
		t.Fatal("task not live")
	}
	prevGate := tk.targetGate.Load()
	tk.targetGate.Store(false) // the gate-on decision is TestDryRunTargetHasNoSideEffects'
	defer tk.targetGate.Store(prevGate)
	if would, dr := m.auditEvaluator(ctx, ev); would != "allow" || dr.Cover != "gate_off" {
		t.Fatalf("gate off: %s %+v", would, dr)
	}
	ev.Attr.Scope = db.TargetScopeRef{TaskID: 1 << 40}
	if would, _ := m.auditEvaluator(ctx, ev); would != "unknown" {
		t.Fatalf("unknown task: %s", would)
	}

	// A release running in this process unattributes the uid at once, before
	// the row changes; a draining row stays unattributed after it.
	if err := m.identities.startReleasing(taskScope, "test release"); err != nil {
		t.Fatal(err)
	}
	if got := check("releasing", 23100, traffic.OwnerUnattributed, db.TargetScopeRef{}); !strings.Contains(got.Reason, "release running") {
		t.Fatalf("reason %q", got.Reason)
	}
	if _, ok, err := m.pg.BeginExecIdentityRelease(ctx, taskScope, "test"); err != nil || !ok {
		t.Fatalf("begin release: %v %v", ok, err)
	}
	m.identities.stopReleasing(taskScope)
	m.identities.mu.Lock()
	clear(m.identities.unattributed)
	m.identities.mu.Unlock()
	if got := check("draining", 23100, traffic.OwnerUnattributed, db.TargetScopeRef{}); got.Reason != "identity draining" {
		t.Fatalf("reason %q", got.Reason)
	}
	check("conversation unaffected", 23101, traffic.OwnerTask, db.TargetScopeRef{ConversationID: conv.ID})
}

type auditLine struct {
	level slog.Level
	msg   string
	args  map[string]string
}

func testAudit(t *testing.T, evaluate func(context.Context, traffic.ConnEvent) (string, intercept.DryRun)) (*connAudit, func() []auditLine, *time.Time) {
	t.Helper()
	a := newConnAudit(evaluate)
	var mu sync.Mutex
	var lines []auditLine
	a.log = func(level slog.Level, msg string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		l := auditLine{level: level, msg: msg, args: map[string]string{}}
		for i := 0; i+1 < len(args); i += 2 {
			l.args[fmt.Sprint(args[i])] = fmt.Sprint(args[i+1])
		}
		lines = append(lines, l)
	}
	now := time.Unix(1_000_000, 0)
	a.now = func() time.Time { return now }
	return a, func() []auditLine {
		mu.Lock()
		defer mu.Unlock()
		return append([]auditLine(nil), lines...)
	}, &now
}

func TestConnAuditLogs(t *testing.T) {
	var evaluated int
	a, lines, now := testAudit(t, func(_ context.Context, ev traffic.ConnEvent) (string, intercept.DryRun) {
		evaluated++
		if ev.Dest == "pinned.example:443" {
			return "allow", intercept.DryRun{Allowed: true, Cover: "pin"}
		}
		return "block", intercept.DryRun{Code: intercept.TargetApprovalPending, Reason: "not approved"}
	})
	ctx := context.Background()
	task := traffic.Attribution{Class: traffic.OwnerTask, UID: 20001, Scope: db.TargetScopeRef{TaskID: 12}}
	a.handle(ctx, traffic.ConnEvent{Kind: traffic.ConnConnect, Dest: "pinned.example:443", Attr: task})
	a.handle(ctx, traffic.ConnEvent{Kind: traffic.ConnSOCKSTCP, Dest: "other.example:22", Attr: task})
	a.handle(ctx, traffic.ConnEvent{Kind: traffic.ConnConnect, Dest: "pinned.example:443", Attr: task}) // folded
	a.handle(ctx, traffic.ConnEvent{Kind: traffic.ConnHTTP, Dest: "x.example:80",
		Attr: traffic.Attribution{Class: traffic.OwnerUnattributed, UID: 20009, Reason: "identity draining"}})
	a.handle(ctx, traffic.ConnEvent{Kind: traffic.ConnHTTP, Dest: "x.example:80",
		Attr: traffic.Attribution{Class: traffic.OwnerUnknown, Reason: "sock_diag: no answer"}})
	*now = now.Add(auditWindow)
	a.handle(ctx, traffic.ConnEvent{Kind: traffic.ConnConnect, Dest: "pinned.example:443", Attr: task})

	got := lines()
	if len(got) != 5 || evaluated != 3 {
		t.Fatalf("%d lines, %d evaluations: %+v", len(got), evaluated, got)
	}
	want := []struct {
		level slog.Level
		msg   string
		args  map[string]string
	}{
		{slog.LevelInfo, "[isolation/audit] task connection", map[string]string{"listener": "connect", "uid": "20001", "scope": "task 12", "dest": "pinned.example:443", "would": "allow", "cover": "pin", "repeats": "0"}},
		{slog.LevelInfo, "[isolation/audit] task connection", map[string]string{"listener": "socks-tcp", "dest": "other.example:22", "would": "block", "code": "TARGET_APPROVAL_PENDING", "reason": "not approved"}},
		{slog.LevelWarn, "[isolation/audit] unattributed connection", map[string]string{"owner": "unattributed", "uid": "20009", "reason": "identity draining", "dest": "x.example:80"}},
		{slog.LevelWarn, "[isolation/audit] unattributed connection", map[string]string{"owner": "unknown", "reason": "sock_diag: no answer"}},
		{slog.LevelInfo, "[isolation/audit] task connection", map[string]string{"dest": "pinned.example:443", "repeats": "1"}},
	}
	for i, w := range want {
		g := got[i]
		if g.level != w.level || g.msg != w.msg {
			t.Fatalf("line %d: %+v, want %s %q", i, g, w.level, w.msg)
		}
		for k, v := range w.args {
			if g.args[k] != v {
				t.Errorf("line %d: %s=%q, want %q (%v)", i, k, g.args[k], v, g.args)
			}
		}
	}
	if _, has := got[3].args["uid"]; has {
		t.Errorf("an unknown owner logged a uid: %v", got[3].args)
	}

	// The server and the untasked executor are not queued at all.
	a.observe(traffic.ConnEvent{Attr: traffic.Attribution{Class: traffic.OwnerServer}})
	a.observe(traffic.ConnEvent{Attr: traffic.Attribution{Class: traffic.OwnerUntasked, UID: 10001}})
	if len(a.ch) != 0 {
		t.Fatalf("%d events queued for the server / untasked", len(a.ch))
	}
}

func TestConnAuditBudget(t *testing.T) {
	a, lines, now := testAudit(t, func(context.Context, traffic.ConnEvent) (string, intercept.DryRun) {
		return "allow", intercept.DryRun{Allowed: true}
	})
	for i := range auditLinesPerSecond + 5 {
		a.handle(context.Background(), traffic.ConnEvent{Kind: traffic.ConnHTTP, Dest: fmt.Sprintf("h%d:80", i),
			Attr: traffic.Attribution{Class: traffic.OwnerUnattributed, UID: 20009}})
	}
	if n := len(lines()); n != auditLinesPerSecond {
		t.Fatalf("%d lines in one second, want %d", n, auditLinesPerSecond)
	}
	if s := a.suppressed.Load(); s != 5 {
		t.Fatalf("suppressed %d, want 5", s)
	}
	a.flushCounters()
	if l := lines(); l[len(l)-1].args["rate_limited"] != "5" {
		t.Fatalf("counter line %+v", l[len(l)-1])
	}
	*now = now.Add(time.Second)
	a.handle(context.Background(), traffic.ConnEvent{Kind: traffic.ConnHTTP, Dest: "late:80",
		Attr: traffic.Attribution{Class: traffic.OwnerUnattributed, UID: 20009}})
	if n := len(lines()); n != auditLinesPerSecond+2 {
		t.Fatalf("next second: %d lines", n)
	}
	// A full queue drops, never blocks.
	for range auditQueue + 3 {
		a.observe(traffic.ConnEvent{Attr: traffic.Attribution{Class: traffic.OwnerUnknown}})
	}
	if d := a.dropped.Load(); d != 3 {
		t.Fatalf("dropped %d, want 3", d)
	}
}

// With the flag off nothing is installed.
func TestStartTrafficAttributionOff(t *testing.T) {
	m := &Manager{}
	m.SetTaskIsolation(TaskIsolation{Mode: execid.ModeOff, Layout: execid.LayoutShared})
	StartTrafficAttribution(context.Background(), m, testExecPriv) // m.traffic is nil: must not panic
}
