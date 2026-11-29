package server

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic"
)

// The release pipeline closes the scope's admitted flows (design 5.7.1,
// P2c-1) at the draining step: before the reap, other scopes untouched.

// portAttributor attributes a client connection by its source port.
type portAttributor struct {
	mu     sync.Mutex
	byPort map[uint16]traffic.Attribution
}

func (a *portAttributor) Attribute(peer, _ netip.AddrPort) traffic.Attribution {
	a.mu.Lock()
	defer a.mu.Unlock()
	if at, ok := a.byPort[peer.Port()]; ok {
		return at
	}
	return traffic.Attribution{Class: traffic.OwnerUnknown, Reason: "test"}
}

func (a *portAttributor) Observe(traffic.ConnEvent) {}

// echoGate admits every attributed connection to the echo server.
type echoGate struct{ to string }

func (g echoGate) Admit(_ context.Context, _ string, attr traffic.Attribution, dest string, _ bool) (traffic.Admission, error) {
	if !attr.Attributed() {
		return traffic.Admission{}, errors.New("not attributed")
	}
	return traffic.Admission{Dest: dest, Dial: func(ctx context.Context, network string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, g.to)
	}}, nil
}

// socksOpen opens a SOCKS5 CONNECT stream attributed to scope.
func socksOpen(t *testing.T, proxyAddr string, pa *portAttributor, scope db.TargetScopeRef) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	pa.mu.Lock()
	pa.byPort[uint16(c.LocalAddr().(*net.TCPAddr).Port)] = traffic.Attribution{Class: traffic.OwnerTask, UID: 20001, Scope: scope}
	pa.mu.Unlock()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	req := []byte{5, 1, 0, 5, 1, 0, 3, 8}
	req = append(req, "app.test"...)
	req = binary.BigEndian.AppendUint16(req, 7)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2+10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[3] != 0 {
		t.Fatalf("socks reply %v %v", reply, err)
	}
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatalf("echo: %v", err)
	}
	return c
}

func isClosed(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

func TestReleaseClosesScopeFlowsWhileDraining(t *testing.T) {
	m, f, task, conv := releaseTestManager(t, "23110-23119")
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})

	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pa := &portAttributor{byPort: map[uint16]traffic.Attribution{}}
	tr.SetAttributor(pa)
	tr.SetGate(echoGate{to: echo.Addr().String()})
	proxyAddr, err := tr.StartSOCKS5(traffic.SOCKS5Config{Addr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	old := m.traffic
	m.traffic = tr
	m.mu.Unlock()
	t.Cleanup(func() {
		m.mu.Lock()
		m.traffic = old
		m.mu.Unlock()
		_ = tr.Close()
	})

	mustEnsure(t, m, task)
	taskConn := socksOpen(t, proxyAddr, pa, task)
	convConn := socksOpen(t, proxyAddr, pa, conv)
	if len(tr.Flows(task)) != 1 || len(tr.Flows(conv)) != 1 {
		t.Fatalf("flows task %v conv %v", tr.Flows(task), tr.Flows(conv))
	}
	var atReap []traffic.FlowInfo
	steps := f.steps()
	reap := steps.reap
	steps.reap = func(uid uint32) error {
		atReap = tr.Flows(task)
		return reap(uid)
	}
	m.identities.release = steps

	rel, err := m.beginScopeRelease(context.Background(), task, "task deleted")
	if err != nil {
		t.Fatal(err)
	}
	// Draining: the task's flow is closed before anything else of the
	// release runs; the conversation's is untouched.
	if !isClosed(taskConn) {
		t.Fatal("the task's flow stayed open while its uid is draining")
	}
	if len(tr.Flows(task)) != 0 {
		t.Fatalf("task flows while draining: %v", tr.Flows(task))
	}
	_ = convConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := convConn.Write([]byte("y")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(convConn, make([]byte, 1)); err != nil {
		t.Fatalf("the conversation's flow was closed: %v", err)
	}
	if err := rel.finish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(atReap) != 0 {
		t.Fatalf("task flows at the reap: %v", atReap)
	}
	if got := f.ranSteps(); got != "reap,ipc,files,record" {
		t.Fatalf("steps: %s", got)
	}
}
