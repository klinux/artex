package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"sync"
	"time"
)

// instanceLockKey is the session-level advisory lock that keeps `artex isolation
// revert-layout` away from running servers (docs/design/task-egress-isolation.md,
// 5.11). Every server holds it in shared mode for its whole lifetime, so several
// servers may share one database; revert-layout takes it exclusively, so it runs
// only when no server does, and a server does not start while it runs.
// 7337741011 is exec_identities.go's allocation lock.
const instanceLockKey int64 = 7337741012

// ErrInstanceLockBusy means the instance lock is held in a conflicting mode by
// another session: a running server (for revert-layout) or a running
// revert-layout (for a server).
var ErrInstanceLockBusy = errors.New("the instance lock is held by another process")

// InstanceLock is a held instance lock. It lives on one pooled connection, kept
// out of the pool until Release: a session-level advisory lock belongs to the
// session that took it.
type InstanceLock struct {
	d         *DB
	exclusive bool

	mu   sync.Mutex
	conn *sql.Conn
	stop chan struct{}
	done chan struct{}
}

// HoldServerLock takes the instance lock in shared mode, as a server does at
// start-up. It fails with ErrInstanceLockBusy while revert-layout holds it.
func (d *DB) HoldServerLock(ctx context.Context) (*InstanceLock, error) {
	return d.takeInstanceLock(ctx, false)
}

// TakeRevertLock takes the instance lock exclusively, as revert-layout does. It
// fails with ErrInstanceLockBusy while any server (or another revert-layout)
// holds it.
func (d *DB) TakeRevertLock(ctx context.Context) (*InstanceLock, error) {
	return d.takeInstanceLock(ctx, true)
}

func (d *DB) takeInstanceLock(ctx context.Context, exclusive bool) (*InstanceLock, error) {
	conn, err := lockInstance(ctx, d, exclusive)
	if err != nil {
		return nil, err
	}
	return &InstanceLock{d: d, exclusive: exclusive, conn: conn}, nil
}

func lockInstance(ctx context.Context, d *DB, exclusive bool) (*sql.Conn, error) {
	conn, err := d.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("instance lock: %w", err)
	}
	fn := "pg_try_advisory_lock_shared"
	if exclusive {
		fn = "pg_try_advisory_lock"
	}
	var ok bool
	if err := conn.QueryRowContext(ctx, `SELECT `+fn+`($1)`, instanceLockKey).Scan(&ok); err != nil {
		discardConn(conn)
		return nil, fmt.Errorf("instance lock: %w", err)
	}
	if !ok {
		conn.Close()
		return nil, ErrInstanceLockBusy
	}
	return conn, nil
}

// discardConn closes conn and keeps its session out of the pool: it may still
// hold the lock.
func discardConn(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	conn.Close()
}

// Keep checks the lock's session every interval. A lost session (the database
// restarted, the connection broke) has lost the lock with it: Keep takes it
// again on a new connection. onLost is called once, and Keep stops, when that
// fails because a conflicting holder took it meanwhile (ErrInstanceLockBusy);
// while the database cannot be reached Keep keeps trying (no other process can
// take the lock then either).
func (l *InstanceLock) Keep(interval time.Duration, onLost func(error)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stop != nil || l.conn == nil {
		return
	}
	l.stop, l.done = make(chan struct{}), make(chan struct{})
	go l.keep(interval, onLost, l.stop, l.done)
}

func (l *InstanceLock) keep(interval time.Duration, onLost func(error), stop, done chan struct{}) {
	defer close(done)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		l.mu.Lock()
		conn := l.conn
		l.mu.Unlock()
		if conn != nil {
			ctx, cancel := context.WithTimeout(context.Background(), interval)
			_, err := conn.ExecContext(ctx, `SELECT 1`)
			cancel()
			if err == nil {
				continue
			}
			discardConn(conn)
		}
		ctx, cancel := context.WithTimeout(context.Background(), interval)
		fresh, err := lockInstance(ctx, l.d, l.exclusive)
		cancel()
		l.mu.Lock()
		select {
		case <-stop:
			l.mu.Unlock()
			if fresh != nil {
				releaseConn(fresh, l.exclusive)
			}
			return
		default:
		}
		l.conn = fresh
		l.mu.Unlock()
		if errors.Is(err, ErrInstanceLockBusy) {
			onLost(err)
			return
		}
	}
}

// Release stops Keep and gives the lock up.
func (l *InstanceLock) Release() error {
	l.mu.Lock()
	stop, done := l.stop, l.done
	l.stop = nil
	l.mu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
	l.mu.Lock()
	conn := l.conn
	l.conn = nil
	l.mu.Unlock()
	if conn == nil {
		return nil
	}
	return releaseConn(conn, l.exclusive)
}

func releaseConn(conn *sql.Conn, exclusive bool) error {
	fn := "pg_advisory_unlock_shared"
	if exclusive {
		fn = "pg_advisory_unlock"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var ok bool
	if err := conn.QueryRowContext(ctx, `SELECT `+fn+`($1)`, instanceLockKey).Scan(&ok); err != nil || !ok {
		discardConn(conn)
		if err != nil {
			return fmt.Errorf("release the instance lock: %w", err)
		}
		return nil
	}
	return conn.Close()
}
