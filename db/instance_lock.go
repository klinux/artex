package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/execid"
)

// instanceLockKey is the session-level advisory lock that keeps `artex isolation
// revert-layout` away from running servers, and a per-task server away from any
// other server (docs/design/task-egress-isolation.md, 5.1 and 5.11). Every
// server holds it for its whole lifetime: in shared mode only with the shared
// layout and isolation off, so several such servers may share one database;
// exclusively once the per-task layout is stored or the mode is audit or on,
// because the release of a uid (stop, reap, IPC and file cleanup) only reaches
// the local PID namespace and filesystem, so a second server would keep
// processes and files of a released uid out of reach. revert-layout takes it
// exclusively, so it runs only when no server does, and a server does not start
// while it runs. 7337741011 is exec_identities.go's allocation lock.
const instanceLockKey int64 = 7337741012

// ErrInstanceLockBusy means the instance lock is held in a conflicting mode by
// another session: a running server (for revert-layout, or for a server when
// either of them needs it exclusively) or a running revert-layout.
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

// HoldServerLock takes the instance lock in shared mode, as a server with the
// shared layout and isolation off does at start-up (HoldServerLockFor). It
// fails with ErrInstanceLockBusy while revert-layout or a per-task server holds
// it.
func (d *DB) HoldServerLock(ctx context.Context) (*InstanceLock, error) {
	return d.takeInstanceLock(ctx, false)
}

// ServerLockExclusive reports whether a server with the isolation mode mode
// must hold the instance lock exclusively: with the mode audit or on, or once a
// layout other than shared is stored (an unknown one included: PlanStartup
// refuses it, the lock does not need to know).
func ServerLockExclusive(mode execid.Mode, stored execid.StoredLayout) bool {
	if mode != execid.ModeOff {
		return true
	}
	return stored.Set && strings.TrimSpace(stored.Layout) != string(execid.LayoutShared)
}

// HoldServerLockFor takes the instance lock as a server with the isolation mode
// mode does at start-up: exclusively when ServerLockExclusive says so, shared
// otherwise. With a shared lock the layout is read again once it is held: a
// per-task server may have migrated the layout and exited in between, and the
// lock is then taken again exclusively. Refusals wrap ErrInstanceLockBusy.
func (d *DB) HoldServerLockFor(ctx context.Context, mode execid.Mode) (*InstanceLock, error) {
	for attempt := 0; ; attempt++ {
		stored, err := d.ExecLayout()
		if err != nil {
			return nil, fmt.Errorf("instance lock: read the layout: %w", err)
		}
		exclusive := ServerLockExclusive(mode, stored)
		l, err := d.takeInstanceLock(ctx, exclusive)
		if errors.Is(err, ErrInstanceLockBusy) {
			if exclusive {
				return nil, fmt.Errorf("%w: with per-task isolation (layout %s, mode %s) a server must be the only one on its database, and another server or `artex isolation revert-layout` is running against it; a release only reaches its own server's processes and files, so several servers are not supported until they coordinate", err, layoutName(stored), mode)
			}
			return nil, fmt.Errorf("%w: a server with per-task isolation, or `artex isolation revert-layout`, is running against this database; start this server once it has stopped", err)
		}
		if err != nil || exclusive {
			return l, err
		}
		stored, err = d.ExecLayout()
		if err != nil {
			l.Release()
			return nil, fmt.Errorf("instance lock: read the layout: %w", err)
		}
		if !ServerLockExclusive(mode, stored) {
			return l, nil
		}
		if err := l.Release(); err != nil {
			return nil, err
		}
		if attempt == 2 {
			return nil, errors.New("instance lock: the stored layout keeps changing while the server starts")
		}
	}
}

func layoutName(s execid.StoredLayout) string {
	if !s.Set {
		return string(execid.LayoutShared)
	}
	return strings.TrimSpace(s.Layout)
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
