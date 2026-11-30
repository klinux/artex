package traffic

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Isolation turned off (SetGate(nil), P2c-2): every admission is
// invalidated first, so no pending admission dials afterwards, and only then
// are the registered connections closed.

// closeConn counts the closes of a dialled connection.
type closeConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeConn) Close() error { c.closed.Store(true); return c.Conn.Close() }

func pipeDial(dials *atomic.Int32, got func(*closeConn)) func(context.Context, string) (net.Conn, error) {
	return func(context.Context, string) (net.Conn, error) {
		dials.Add(1)
		a, b := net.Pipe()
		b.Close()
		c := &closeConn{Conn: a}
		if got != nil {
			got(c)
		}
		return c, nil
	}
}

// The order: between the two phases every pending admission already refuses
// its dial while no registered connection is closed yet; afterwards every
// connection is closed and the registry is empty.
func TestGateOffInvalidatesBeforeClosing(t *testing.T) {
	tr := &Traffic{}
	tr.SetGate(byGate{})
	var dials atomic.Int32
	reg := func(dest string, client io.Closer) Admission {
		h := tr.flows.register(tr.flows.begin(scope7), ConnSOCKSTCP, dest, AdmittedBy{}, client)
		return track(Admission{Dial: pipeDial(&dials, nil)}, h)
	}
	activeClient := &countCloser{}
	active := reg("open.test:1", activeClient)
	up, err := active.Dial(context.Background(), "tcp")
	if err != nil {
		t.Fatal(err)
	}
	pending := reg("pending.test:1", nil)
	other := tr.flows.register(tr.flows.begin(scope8), ConnHTTP, "other.test:80", AdmittedBy{}, &countCloser{})
	dialled := dials.Load()
	var phase1 []string
	tr.flows.betweenPhases = func() {
		if _, err := pending.Dial(context.Background(), "tcp"); err == nil {
			phase1 = append(phase1, "a pending admission dialled after the invalidation")
		}
		if activeClient.n.Load() != 0 || up.(*closeConn).closed.Load() {
			phase1 = append(phase1, "a connection was closed before every admission was invalidated")
		}
		if other.live() {
			phase1 = append(phase1, "another scope's admission is still live")
		}
	}
	tr.SetGate(nil)
	if len(phase1) != 0 {
		t.Fatal(phase1)
	}
	if activeClient.n.Load() != 1 || !up.(*closeConn).closed.Load() || tr.flows.count() != 0 {
		t.Fatalf("after: client closed %d, upstream closed %v, left %d", activeClient.n.Load(), up.(*closeConn).closed.Load(), tr.flows.count())
	}
	if _, err := pending.Dial(context.Background(), "tcp"); err == nil || dials.Load() != dialled {
		t.Fatal("a pending admission dialled after the gate was removed")
	}
	if tr.currentGate() != nil {
		t.Fatal("the gate is still installed")
	}
}

// slowGate decides after release is closed (a decision in flight).
type slowGate struct {
	byGate
	entered chan struct{}
	release chan struct{}
}

func (g *slowGate) Admit(ctx context.Context, kind string, attr Attribution, dest string, via bool) (Admission, error) {
	close(g.entered)
	<-g.release
	return g.byGate.Admit(ctx, kind, attr, dest, via)
}

// A pending admission racing the switch: whatever it dialled before the
// invalidation is closed, it dials nothing after; a decision in flight
// across the switch is refused.
func TestGateOffRacesPendingAdmission(t *testing.T) {
	for i := 0; i < 50; i++ {
		tr := &Traffic{}
		tr.SetGate(byGate{})
		var dials atomic.Int32
		var mu sync.Mutex
		var got []*closeConn
		h := tr.flows.register(tr.flows.begin(scope7), ConnHTTP, "race.test:80", AdmittedBy{}, nil)
		a := track(Admission{Dial: pipeDial(&dials, func(c *closeConn) { mu.Lock(); got = append(got, c); mu.Unlock() })}, h)
		var wg sync.WaitGroup
		var stuck atomic.Bool
		wg.Add(1)
		go func() {
			defer wg.Done()
			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err := a.Dial(context.Background(), "tcp"); err != nil {
					return
				}
				if time.Now().After(deadline) {
					stuck.Store(true)
					return
				}
			}
		}()
		tr.SetGate(nil)
		after := dials.Load()
		wg.Wait()
		if stuck.Load() {
			t.Fatal("the admission kept dialling after the switch")
		}
		for _, c := range got {
			if !c.closed.Load() {
				t.Fatal("a connection the racing admission dialled is still open after the switch")
			}
		}
		// At most the one dial already past its check when the
		// invalidation ran; that one is closed when attached.
		if d := dials.Load(); d > after+1 {
			t.Fatalf("dialled %d times after the switch", d-after)
		}
		if _, err := a.Dial(context.Background(), "tcp"); err == nil {
			t.Fatal("the admission dials after the switch")
		}
	}

	// A decision in flight: its gate answers after the switch.
	tr := &Traffic{}
	g := &slowGate{entered: make(chan struct{}), release: make(chan struct{})}
	tr.SetGate(g)
	errc := make(chan error, 1)
	go func() {
		_, err := tr.admitConn(context.Background(), g, ConnSOCKSTCP, taskAttr(7), true, "late.test:1", false, nil)
		errc <- err
	}()
	<-g.entered
	tr.SetGate(nil)
	close(g.release)
	if err := <-errc; err == nil || tr.flows.count() != 0 {
		t.Fatalf("a decision in flight across the switch: %v, %d registered", err, tr.flows.count())
	}
}

// End to end: an open SOCKS5 stream of a task and its trickling plain-HTTP
// request through the recording proxy; the server's own (ungated) stream is
// untouched. After the switch the stream is closed, the request dials
// nothing, and a new connection of the task is not gated.
func TestGateOffEndToEnd(t *testing.T) {
	tr, fa, g := gatedProxy(t, taskAttr(7))
	echo := startStreamEcho(t)
	echoAddr := echo.Addr().String()
	g.permit("app.test:7", echoAddr)
	app := newCountingServer(t, "app", false)
	g.permit("app.test:80", app.addr())
	socks, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	task, rep := socks5DialNoAuth(t, socks, "app.test", 7)
	if rep != socks5RepSuccess {
		t.Fatalf("task stream: 0x%02x", rep)
	}
	echoOnce(t, task, "a")
	c, br := dialProxy(t, tr)
	fmt.Fprintf(c, "POST http://app.test/ HTTP/1.1\r\nHost: app.test\r\nContent-Length: 10\r\n\r\nhello")
	waitUntil(t, "the decision", func() bool { return len(tr.Flows(scope7)) == 2 })
	setAttr(fa, Attribution{Class: OwnerServer})
	host, port, _ := net.SplitHostPort(echoAddr)
	var p int
	fmt.Sscan(port, &p)
	server, rep := socks5DialNoAuth(t, socks, host, p)
	if rep != socks5RepSuccess {
		t.Fatalf("server stream: 0x%02x", rep)
	}
	echoOnce(t, server, "s")

	tr.SetGate(nil)
	if !closedSoon(task, task) {
		t.Fatal("the task's stream stayed open")
	}
	_, _ = io.WriteString(c, "world")
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if resp, err := http.ReadResponse(br, nil); err == nil && resp.StatusCode == 200 {
		t.Fatal("the pending request went through after the switch")
	}
	if _, dials := g.snapshot(); len(dials) != 1 || app.hits.Load() != 0 {
		t.Fatalf("dials %v hits %d", dials, app.hits.Load())
	}
	echoOnce(t, server, "t")
	waitNoFlows(t, tr)
	// Not gated any more: a new connection of the task goes out directly.
	setAttr(fa, taskAttr(7))
	again, rep := socks5DialNoAuth(t, socks, host, p)
	if rep != socks5RepSuccess {
		t.Fatalf("after the switch: 0x%02x", rep)
	}
	echoOnce(t, again, "u")
	if calls, _ := g.snapshot(); len(calls) != 2 {
		t.Fatalf("the gate was asked after the switch: %v", calls)
	}
}
