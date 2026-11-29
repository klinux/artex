package server

import (
	"context"
	"database/sql"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egressfw"
	"github.com/Autumn-27/artex/traffic"
)

// End to end, with the kernel's answer: clients of distinct uids reach the
// real recording proxy; the exchange of the task's uid is recorded under the
// task, the one of a uid without an identity under none.
func TestTrafficAttributionRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (a user namespace with mapped sub-uids is enough)")
	}
	if err := egressfw.ProbeSocketOwner(); err != nil {
		t.Skip("sock_diag unavailable:", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl not found")
	}
	m := isolationTestManager(t)
	ctx := context.Background()
	iso, err := ResolveTaskIsolation(ctx, m.pg, TaskIsolationOptions{Mode: "audit", UIDRange: "23200-23203", Priv: testExecPriv, Epoch: "attr-root"})
	if err != nil {
		t.Fatal(err)
	}
	m.SetTaskIsolation(iso)
	task, err := m.CreateTask("attribution root", "real sockets", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if err := m.ensureTaskIdentity(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if id, ok := m.TaskIdentity(db.TargetScopeRef{TaskID: taskID}); !ok || id.UID != 23200 {
		t.Fatalf("task identity %+v %v", id, ok)
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer target.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetProxyAuth(traffic.ProxyAuth{Mode: traffic.ProxyAuthOff})
	audit := newConnAudit(m.auditEvaluator)
	tr.SetAttributor(&taskAttributor{ids: m.identities, legacy: testExecPriv.UID, rng: iso.Range, owner: egressfw.SocketOwner, audit: audit})
	go func() { _ = tr.Start() }()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("proxy did not start")
		}
	}

	fetch := func(uid uint32, path string) {
		t.Helper()
		c := exec.Command(curl, "-sS", "--max-time", "5", "-x", "http://"+addr, target.URL+path)
		c.Dir = "/"
		c.Env = []string{"PATH=/usr/bin:/bin"}
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		if out, err := c.CombinedOutput(); err != nil || string(out) != "ok" {
			t.Fatalf("curl as uid %d: %v %q", uid, err, out)
		}
	}
	fetch(23200, "/task")
	fetch(23203, "/nobody")
	fetch(testExecPriv.UID, "/untasked")

	want := map[string]int64{"/task": taskID, "/nobody": 0, "/untasked": 0}
	got := map[string]int64{}
	for deadline := time.Now().Add(5 * time.Second); len(got) < len(want) && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		rows, err := tr.DB().Query(`SELECT url, task_id FROM exchanges`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var u string
			var task sql.NullInt64
			if err := rows.Scan(&u, &task); err != nil {
				t.Fatal(err)
			}
			got[u[len(target.URL):]] = task.Int64
		}
		rows.Close()
	}
	for p, w := range want {
		if g, ok := got[p]; !ok || g != w {
			t.Errorf("%s recorded under task %d (present %v), want %d", p, g, ok, w)
		}
	}
	// The audit saw the task's connection and the anomaly; the untasked
	// executor is not queued.
	seen := map[traffic.OwnerClass]int{}
	for len(audit.ch) > 0 {
		ev := <-audit.ch
		seen[ev.Attr.Class]++
		if ev.Attr.Class == traffic.OwnerTask && ev.Attr.Scope.TaskID != taskID {
			t.Errorf("task event with scope %+v", ev.Attr.Scope)
		}
	}
	if seen[traffic.OwnerTask] != 1 || seen[traffic.OwnerUnattributed] != 1 || len(seen) != 2 {
		t.Errorf("audit events by class: %v", seen)
	}
}
