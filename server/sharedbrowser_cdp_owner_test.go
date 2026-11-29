package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/websocket"
)

// echoCDPBrowser is a shared browser whose CDP pipe answers every command with
// its method name.
func echoCDPBrowser(t *testing.T, cfg sharedBrowserConfig) *sharedBrowser {
	t.Helper()
	c2pR, c2pW := io.Pipe()
	p2cR, p2cW := io.Pipe()
	go func() {
		defer c2pW.Close()
		tr := newPipeCDPTransport(c2pW, p2cR)
		for {
			raw, err := tr.ReadMessage()
			if err != nil {
				return
			}
			var req struct {
				ID     int64  `json:"id"`
				Method string `json:"method"`
			}
			if json.Unmarshal(raw, &req) != nil {
				continue
			}
			resp, _ := json.Marshal(map[string]any{"id": req.ID, "result": map[string]any{"echo": req.Method}})
			if tr.WriteMessage(resp) != nil {
				return
			}
		}
	}()
	b := newSharedBrowser(context.Background(), cfg)
	b.conn = newPipeCDP(p2cW, c2pR, nil)
	t.Cleanup(func() { b.conn.Close() })
	return b
}

// fakeOwner reports a settable uid for every client socket and records the
// tuples it was asked about.
type fakeOwner struct {
	mu    sync.Mutex
	uid   uint32
	err   error
	asked [][2]netip.AddrPort
}

func (f *fakeOwner) set(uid uint32, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uid, f.err = uid, err
}

func (f *fakeOwner) lookup(peer, dst netip.AddrPort) (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, [2]netip.AddrPort{peer, dst})
	return f.uid, f.err
}

func cdpStatus(t *testing.T, url string) int {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// With the per-task layout a valid token is not enough: the client socket must
// be owned by root or by the uid the browser serves (and the token was issued
// for). Design 5.7, D10.
func TestCDPProxyOwnerCheck(t *testing.T) {
	owner := &fakeOwner{}
	b := echoCDPBrowser(t, sharedBrowserConfig{SocketOwner: owner.lookup})
	b.priv = ExecPrivilege{Enabled: true, UID: 23000, GID: 23000}
	ep, _, err := b.IssueMCPEndpoint("t1/i1")
	if err != nil {
		t.Fatal(err)
	}
	defer b.cdpProxy.Close()
	version := strings.Replace(strings.Replace(ep, "ws://", "http://", 1), "/devtools/browser", "/json/version", 1)

	owner.set(23000, nil)
	if got := cdpStatus(t, version); got != http.StatusOK {
		t.Fatalf("the browser's uid: %d", got)
	}
	owner.mu.Lock()
	last := owner.asked[len(owner.asked)-1]
	owner.mu.Unlock()
	if last[1] != netip.MustParseAddrPort(b.cdpProxy.addr) || !last[0].Addr().IsLoopback() {
		t.Fatalf("looked up %v, want the client -> %s", last, b.cdpProxy.addr)
	}
	owner.set(0, nil)
	if got := cdpStatus(t, version); got != http.StatusOK {
		t.Fatalf("root: %d", got)
	}
	owner.set(23001, nil)
	if got := cdpStatus(t, version); got != http.StatusForbidden {
		t.Fatalf("another task's uid with a valid token: %d, want 403", got)
	}
	if _, resp, err := websocket.DefaultDialer.Dial(ep, nil); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("another task's uid, WebSocket: %v %v, want 403", err, resp)
	}
	owner.set(0, errors.New("sock_diag: no answer"))
	if got := cdpStatus(t, version); got != http.StatusForbidden {
		t.Fatalf("unknown owner: %d, want 403", got)
	}
	// An invalid token is still 401 whoever asks.
	owner.set(23000, nil)
	if got := cdpStatus(t, "http://"+b.cdpProxy.addr+"/cdp/bad/json/version"); got != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", got)
	}

	// An open session ends when the browser switches uid; the old token no
	// longer admits the new uid either.
	ws, _, err := websocket.DefaultDialer.Dial(ep, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	if err := ws.WriteJSON(map[string]any{"id": 1, "method": "Browser.getVersion"}); err != nil {
		t.Fatal(err)
	}
	var reply map[string]any
	if err := ws.ReadJSON(&reply); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.priv = ExecPrivilege{Enabled: true, UID: 23001, GID: 23001}
	b.mu.Unlock()
	_ = ws.WriteJSON(map[string]any{"id": 2, "method": "Browser.getVersion"})
	if err := ws.ReadJSON(&reply); err == nil {
		t.Fatalf("the session went on after the uid switch: %v", reply)
	}
	owner.set(23001, nil)
	if got := cdpStatus(t, version); got != http.StatusForbidden {
		t.Fatalf("old token after the switch: %d, want 403", got)
	}
	ep2, _, err := b.IssueMCPEndpoint("t2/i1")
	if err != nil {
		t.Fatal(err)
	}
	if got := cdpStatus(t, strings.Replace(strings.Replace(ep2, "ws://", "http://", 1), "/devtools/browser", "/json/version", 1)); got != http.StatusOK {
		t.Fatalf("new token, new uid: %d", got)
	}
}

// With the shared layout (no SocketOwner) the owner is never looked up.
func TestCDPProxyNoOwnerCheckSharedLayout(t *testing.T) {
	b := echoCDPBrowser(t, sharedBrowserConfig{})
	ep, _, err := b.IssueMCPEndpoint("t1/i1")
	if err != nil {
		t.Fatal(err)
	}
	defer b.cdpProxy.Close()
	if b.cdpProxy.owner != nil {
		t.Fatal("owner check installed without the per-task layout")
	}
	if got := cdpStatus(t, strings.Replace(strings.Replace(ep, "ws://", "http://", 1), "/devtools/browser", "/json/version", 1)); got != http.StatusOK {
		t.Fatalf("status %d", got)
	}
}
