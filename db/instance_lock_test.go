package db

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func instanceLockDBs(t *testing.T) (*DB, *DB) {
	t.Helper()
	dsn := scratchDSN(t, "instance_lock")
	var out [2]*DB
	for i := range out {
		d, err := Open(dsn)
		if err != nil {
			SkipPGUnavailable(t, err)
		}
		t.Cleanup(func() { d.Close() })
		out[i] = d
	}
	return out[0], out[1]
}

// TestInstanceLock: servers share the lock (two servers on one database), and
// revert-layout gets it only when no server holds it, and keeps servers out
// while it runs.
func TestInstanceLock(t *testing.T) {
	a, b := instanceLockDBs(t)
	ctx := context.Background()
	s1, err := a.HoldServerLock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := b.HoldServerLock(ctx)
	if err != nil {
		t.Fatalf("a second server on the same database: %v", err)
	}
	if _, err := b.TakeRevertLock(ctx); !errors.Is(err, ErrInstanceLockBusy) {
		t.Fatalf("revert-layout while two servers run: %v", err)
	}
	if err := s1.Release(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.TakeRevertLock(ctx); !errors.Is(err, ErrInstanceLockBusy) {
		t.Fatalf("revert-layout while one server runs: %v", err)
	}
	if err := s2.Release(); err != nil {
		t.Fatal(err)
	}
	rv, err := a.TakeRevertLock(ctx)
	if err != nil {
		t.Fatalf("revert-layout with no server: %v", err)
	}
	if _, err := b.HoldServerLock(ctx); !errors.Is(err, ErrInstanceLockBusy) {
		t.Fatalf("a server start during revert-layout: %v", err)
	}
	if _, err := b.TakeRevertLock(ctx); !errors.Is(err, ErrInstanceLockBusy) {
		t.Fatalf("a second revert-layout: %v", err)
	}
	if err := rv.Release(); err != nil {
		t.Fatal(err)
	}
	s3, err := b.HoldServerLock(ctx)
	if err != nil {
		t.Fatalf("a server start after revert-layout: %v", err)
	}
	if err := s3.Release(); err != nil {
		t.Fatal(err)
	}
}

func lockBackendPID(t *testing.T, l *InstanceLock) int {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var pid int
	if err := l.conn.QueryRowContext(context.Background(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}

// lockHolders lists the sessions holding the instance lock.
func lockHolders(t *testing.T, d *DB) []int {
	t.Helper()
	rows, err := d.Query(`SELECT pid FROM pg_locks WHERE locktype='advisory' AND granted
		AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
		AND classid=$1 AND objid=$2 AND objsubid=1`, instanceLockKey>>32, instanceLockKey&0xffffffff)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var pid int
		if err := rows.Scan(&pid); err != nil {
			t.Fatal(err)
		}
		out = append(out, pid)
	}
	return out
}

// TestInstanceLockKeep: a server whose lock session dies takes the lock again;
// when revert-layout took it meanwhile, the server is told it lost it.
func TestInstanceLockKeep(t *testing.T) {
	a, b := instanceLockDBs(t)
	ctx := context.Background()
	s, err := a.HoldServerLock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Release()
	var lost atomic.Value
	s.Keep(20*time.Millisecond, func(err error) { lost.Store(err) })

	old := lockBackendPID(t, s)
	if pids := lockHolders(t, b); len(pids) != 1 || pids[0] != old {
		t.Fatalf("lock holders %v, want [%d]", pids, old)
	}
	if _, err := b.Exec(`SELECT pg_terminate_backend($1)`, old); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if pids := lockHolders(t, b); len(pids) == 1 && pids[0] != old {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the lock was not taken again")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := b.TakeRevertLock(ctx); !errors.Is(err, ErrInstanceLockBusy) {
		t.Fatalf("revert-layout after the server took the lock again: %v", err)
	}

	// The session dies and revert-layout wins the race for the lock.
	s.mu.Lock()
	conn := s.conn
	s.conn = nil // the keeper retries without pinging
	s.mu.Unlock()
	discardConn(conn)
	rv, err := b.TakeRevertLock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rv.Release()
	for lost.Load() == nil {
		if time.Now().After(deadline.Add(5 * time.Second)) {
			t.Fatal("the server was not told it lost the lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := lost.Load().(error); !errors.Is(err, ErrInstanceLockBusy) {
		t.Fatalf("lost with %v", err)
	}
}
