package traffic

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

// fakeAttributor attributes every connection to one scope and records what it
// was asked and told.
type fakeAttributor struct {
	attr   Attribution
	mu     sync.Mutex
	asked  [][2]netip.AddrPort
	events []ConnEvent
	// udpOwner, when set, answers UDPOwner.
	udpOwner func(client, relay netip.AddrPort) (uint32, error)
	// byPort, when set, attributes by the client's source port.
	byPort map[uint16]Attribution
}

func (f *fakeAttributor) Attribute(peer, dst netip.AddrPort) Attribution {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, [2]netip.AddrPort{peer, dst})
	if a, ok := f.byPort[peer.Port()]; ok {
		return a
	}
	return f.attr
}

// UDPOwner answers every datagram as sent by the attributed uid, unless
// udpOwner is set.
func (f *fakeAttributor) UDPOwner(client, relay netip.AddrPort) (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.udpOwner != nil {
		return f.udpOwner(client, relay)
	}
	return f.attr.UID, nil
}

func (f *fakeAttributor) Observe(e ConnEvent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
}

func (f *fakeAttributor) snapshot() ([][2]netip.AddrPort, []ConnEvent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][2]netip.AddrPort(nil), f.asked...), append([]ConnEvent(nil), f.events...)
}

func taskAttr(id int64) Attribution {
	return Attribution{Class: OwnerTask, UID: 20001, Scope: db.TargetScopeRef{TaskID: id}}
}

func waitScopes(t *testing.T, tr *Traffic, table string, want int) []int64 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rows, err := tr.db.Query(`SELECT COALESCE(task_id, 0) FROM ` + table + ` ORDER BY rowid`)
		if err != nil {
			t.Fatal(err)
		}
		var got []int64
		for rows.Next() {
			var v int64
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			got = append(got, v)
		}
		rows.Close()
		if len(got) >= want || time.Now().After(deadline) {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func hasEvent(evs []ConnEvent, kind, dest string) bool {
	for _, e := range evs {
		if e.Kind == kind && e.Dest == dest {
			return true
		}
	}
	return false
}

// Recording proxy: a plain-HTTP request and a CONNECT (intercepted TLS) are
// attributed once per client connection, reported, and recorded with the
// scope; requests inside the tunnel are not reported again.
func TestMITMAttribution(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	plain := httptest.NewServer(handler)
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(handler)
	defer tlsSrv.Close()
	tlsURL := strings.Replace(tlsSrv.URL, "127.0.0.1", "localhost", 1)

	tr, _, _ := startProxy(t)
	fa := &fakeAttributor{attr: taskAttr(42)}
	tr.SetAttributor(fa)
	c := proxyClient(t, tr, tr.ProxyAddr())
	get(t, c, plain.URL+"/a")
	get(t, c, plain.URL+"/b")
	get(t, c, tlsURL+"/c")
	get(t, c, tlsURL+"/d")

	if got := waitScopes(t, tr, "exchanges", 4); len(got) != 4 || got[0] != 42 || got[3] != 42 {
		t.Fatalf("exchange scopes %v, want four of task 42", got)
	}
	asked, evs := fa.snapshot()
	proxyAP := netip.MustParseAddrPort(tr.addr)
	for _, a := range asked {
		if a[1] != proxyAP {
			t.Errorf("looked up with dst %s, want the proxy listener %s", a[1], proxyAP)
		}
	}
	// One plain-HTTP connection (kept alive) and one tunnel: two lookups.
	if len(asked) != 2 {
		t.Errorf("%d lookups, want 2 (one per client connection): %v", len(asked), asked)
	}
	plainDest := strings.TrimPrefix(plain.URL, "http://")
	tlsDest := strings.TrimPrefix(tlsURL, "https://")
	if !hasEvent(evs, ConnHTTP, plainDest) || !hasEvent(evs, ConnConnect, tlsDest) {
		t.Errorf("events %+v, want http %s and connect %s", evs, plainDest, tlsDest)
	}
	for _, e := range evs {
		if e.Kind == ConnHTTP && e.Dest != plainDest {
			t.Errorf("a request inside the tunnel was reported: %+v", e)
		}
		if e.Attr.Scope.TaskID != 42 {
			t.Errorf("event without the scope: %+v", e)
		}
	}
	c.CloseIdleConnections()
	deadline := time.Now().Add(5 * time.Second)
	for n := 1; n > 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		n = 0
		tr.clientAttrs.Range(func(any, any) bool { n++; return true })
	}
	tr.clientAttrs.Range(func(k, _ any) bool { t.Errorf("attribution of closed client %v kept", k); return true })
}

// With no attributor (isolation off) nothing is looked up or recorded.
func TestMITMAttributionOff(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer plain.Close()
	tr, _, _ := startProxy(t)
	get(t, proxyClient(t, tr, tr.ProxyAddr()), plain.URL+"/a")
	if got := waitScopes(t, tr, "exchanges", 1); len(got) != 1 || got[0] != 0 {
		t.Fatalf("scopes %v, want one unattributed", got)
	}
	tr.clientAttrs.Range(func(k, _ any) bool { t.Errorf("attribution stored with attribution off: %v", k); return true })
}

// An unattributed owner is reported, and its traffic recorded without scope.
func TestMITMUnattributedNotRecordedAsScope(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer plain.Close()
	tr, _, _ := startProxy(t)
	// A scope with a non-task class must never be recorded.
	fa := &fakeAttributor{attr: Attribution{Class: OwnerUnattributed, UID: 20009, Scope: db.TargetScopeRef{TaskID: 7}, Reason: "draining"}}
	tr.SetAttributor(fa)
	get(t, proxyClient(t, tr, tr.ProxyAddr()), plain.URL+"/a")
	if got := waitScopes(t, tr, "exchanges", 1); len(got) != 1 || got[0] != 0 {
		t.Fatalf("scopes %v, want one unattributed", got)
	}
	if _, evs := fa.snapshot(); len(evs) != 1 || evs[0].Attr.Class != OwnerUnattributed {
		t.Fatalf("events %+v", evs)
	}
}

func dialCtxCheck(t *testing.T, want int64) (func(ctx context.Context, network, addr string) (net.Conn, error), func() int) {
	var mu sync.Mutex
	seen := 0
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
			a, ok := AttributionFromContext(ctx)
			mu.Lock()
			if ok && a.Scope.TaskID == want {
				seen++
			}
			mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}, func() int {
			mu.Lock()
			defer mu.Unlock()
			return seen
		}
}

func TestSOCKS5Attribution(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	ln, _ := startEchoServer(t, "tcp", "127.0.0.1:0")
	host, portS, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portS)

	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	fa := &fakeAttributor{attr: taskAttr(7)}
	tr.SetAttributor(fa)
	dial, seen := dialCtxCheck(t, 7)
	proxyAddr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0", DialContext: dial})
	if err != nil {
		t.Fatal(err)
	}
	c, rep := socks5DialNoAuth(t, proxyAddr, host, port)
	if rep != socks5RepSuccess {
		t.Fatalf("rep 0x%02x", rep)
	}
	_, _ = c.Write([]byte("x"))
	_ = c.(*net.TCPConn).CloseWrite()
	_, _ = io.ReadAll(c)
	c.Close()
	if got := waitScopes(t, tr, "raw_tcp_streams", 1); len(got) != 1 || got[0] != 7 {
		t.Fatalf("raw tcp scopes %v", got)
	}
	asked, evs := fa.snapshot()
	if len(asked) != 1 || asked[0][1] != netip.MustParseAddrPort(proxyAddr) {
		t.Fatalf("lookups %v, want one with the listener %s", asked, proxyAddr)
	}
	if !hasEvent(evs, ConnSOCKSTCP, ln.Addr().String()) {
		t.Fatalf("events %+v", evs)
	}
	if seen() != 1 {
		t.Fatal("the dial context did not carry the attribution")
	}
}

func TestSOCKS5UDPAttribution(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	echo, _ := startUDPEchoServer(t, "127.0.0.1:0")
	echoAddr := echo.LocalAddr().(*net.UDPAddr)

	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	fa := &fakeAttributor{attr: taskAttr(8)}
	tr.SetAttributor(fa)
	var ctxSeen sync.Map
	proxyAddr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0", EnableUDP: true,
		ResolveUDP4: func(ctx context.Context, addr string) (*net.UDPAddr, error) {
			if a, ok := AttributionFromContext(ctx); ok {
				ctxSeen.Store(a.Scope.TaskID, true)
			}
			return net.ResolveUDPAddr("udp4", addr)
		}})
	if err != nil {
		t.Fatal(err)
	}
	ctrl, relay, rep := socks5UDPAssociate(t, proxyAddr, true, socks5AtypIPv4, "0.0.0.0", 0)
	if rep != socks5RepSuccess {
		t.Fatalf("rep 0x%02x", rep)
	}
	defer ctrl.Close()
	cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	for range 2 {
		if _, err := cli.WriteToUDP(makeClientUDPPacketIPv4(echoAddr.IP, echoAddr.Port, 0, []byte("q")), relay); err != nil {
			t.Fatal(err)
		}
		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		if _, _, err := cli.ReadFromUDP(buf); err != nil {
			t.Fatal(err)
		}
	}
	if got := waitScopes(t, tr, "raw_udp_datagrams", 4); len(got) != 4 || got[0] != 8 || got[3] != 8 {
		t.Fatalf("udp scopes %v", got)
	}
	_, evs := fa.snapshot()
	n := 0
	for _, e := range evs {
		if e.Kind == ConnSOCKSUDP {
			n++
		}
	}
	if n != 1 || !hasEvent(evs, ConnSOCKSUDP, echoAddr.String()) {
		t.Fatalf("udp events %+v, want one for %s", evs, echoAddr)
	}
	if _, ok := ctxSeen.Load(int64(8)); !ok {
		t.Fatal("the association context did not carry the attribution")
	}
}

// The transparent listener looks the owner up with the original destination,
// which is what the client socket is connected to.
func TestTransparentAttribution(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	ln, _ := startEchoServer(t, "tcp4", "127.0.0.1:0")
	echo := ln.Addr().(*net.TCPAddr)

	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	fa := &fakeAttributor{attr: taskAttr(9)}
	tr.SetAttributor(fa)
	dial, seen := dialCtxCheck(t, 9)
	addr, err := tr.StartTransparentTCP(TransparentTCPConfig{Addr: "127.0.0.1:0", DialContext: dial,
		origDst: func(net.Conn) (net.IP, int, error) { return echo.IP.To4(), echo.Port, nil }})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("x"))
	_ = c.(*net.TCPConn).CloseWrite()
	_, _ = io.ReadAll(c)
	c.Close()
	if got := waitScopes(t, tr, "raw_tcp_streams", 1); len(got) != 1 || got[0] != 9 {
		t.Fatalf("scopes %v", got)
	}
	asked, evs := fa.snapshot()
	if len(asked) != 1 || asked[0][1] != echo.AddrPort() {
		t.Fatalf("lookups %v, want dst = original destination %s", asked, echo.AddrPort())
	}
	if !hasEvent(evs, ConnTransparent, echo.String()) || seen() != 1 {
		t.Fatalf("events %+v, dial ctx seen %d", evs, seen())
	}
}
