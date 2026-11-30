package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// cdpProxy is the server-owned authenticated CDP endpoint exposed to
// playwright-mcp. Every agent run receives an ephemeral 256-bit random token
// that is revoked when the run finishes. Unauthenticated callers (such as an
// agent Bash process scanning loopback ports) receive 401 Unauthorized, and
// requests while the operator holds control or another holder owns the lease
// receive 403 Forbidden.
//
// Residual risk: because playwright-mcp runs under the same executor UID as
// agent Bash, its --cdp-endpoint argv token is readable via /proc/<pid>/cmdline
// by same-UID agent processes while that run is active. Mitigations: Chromium
// itself exposes no TCP port on Unix (--remote-debugging-pipe), tokens are
// revoked immediately when the run ends, and this proxy re-checks token
// validity, operator hold (operatorActiveLocked), and active lease on every
// HTTP request and every WebSocket message so operator take-over cannot be
// bypassed even if the token is read.
//
// With the per-task layout /proc/<pid>/cmdline stays world-readable (no hidepid),
// so another task's uid can read the token too. The proxy therefore also checks
// who connects (design 5.7, D10; P2a): with owner set (the per-task layout), a
// request is served only when the kernel reports its client socket as owned by
// root (the server) or by the uid the browser currently runs as, which must be
// the uid the token was issued for. Any other owner, and a failed lookup, get
// 403 even with a valid token.
type cdpProxy struct {
	b        *sharedBrowser
	ln       net.Listener
	srv      *http.Server
	addr     string
	upgrader websocket.Upgrader
	// owner looks up the uid of a client socket (egressfw.SocketOwner); nil
	// with the shared layout, where every agent process is one uid.
	owner func(peer, dst netip.AddrPort) (uint32, error)
	// unlisten closes the port in the egress firewall again (nil: none).
	unlisten func()

	mu     sync.Mutex
	tokens map[string]cdpToken
}

// cdpToken is one per-run token: its holder and the uid the browser ran as
// when it was issued.
type cdpToken struct {
	holder string
	uid    uint32
}

func newCDPProxy(b *sharedBrowser) (*cdpProxy, error) {
	return newCDPProxyWithOwner(b, b.cfg.SocketOwner)
}

func newCDPProxyWithOwner(b *sharedBrowser, owner func(peer, dst netip.AddrPort) (uint32, error)) (*cdpProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("cdp proxy listen: %w", err)
	}
	p := &cdpProxy{
		b:      b,
		ln:     ln,
		addr:   ln.Addr().String(),
		owner:  owner,
		tokens: map[string]cdpToken{},
		upgrader: websocket.Upgrader{
			ReadBufferSize:  1 << 16,
			WriteBufferSize: 1 << 16,
			CheckOrigin:     func(*http.Request) bool { return true },
		},
	}
	p.srv = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if b != nil && b.cfg.LocalListener != nil {
		// Before the endpoint is handed out: the browser MCP runs as a
		// policed uid, which reaches only the listed loopback ports.
		p.unlisten = b.cfg.LocalListener(p.addr)
	}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

func (p *cdpProxy) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.tokens = map[string]cdpToken{}
	p.mu.Unlock()
	_ = p.srv.Close()
	if p.unlisten != nil {
		p.unlisten()
	}
}

// IssueToken mints a token for holder, bound to uid, the identity the
// browser runs as for that holder's run.
func (p *cdpProxy) IssueToken(holder string, uid uint32) (token string, endpoint string, revoke func()) {
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	token = hex.EncodeToString(raw[:])
	p.mu.Lock()
	p.tokens[token] = cdpToken{holder: holder, uid: uid}
	p.mu.Unlock()
	endpoint = fmt.Sprintf("ws://%s/cdp/%s/devtools/browser", p.addr, token)
	return token, endpoint, func() { p.RevokeToken(token) }
}

func (p *cdpProxy) RevokeToken(token string) {
	if p == nil || token == "" {
		return
	}
	p.mu.Lock()
	delete(p.tokens, token)
	p.mu.Unlock()
}

// authenticate extracts the bearer token from Authorization header or
// /cdp/<token>/... path prefix and matches it in constant time.
func (p *cdpProxy) authenticate(r *http.Request) (token string, tok cdpToken, restPath string, ok bool) {
	path := r.URL.Path
	if trimmed, hasPrefix := strings.CutPrefix(path, "/cdp/"); hasPrefix {
		if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
			token = trimmed[:idx]
			restPath = trimmed[idx:]
		} else {
			token = trimmed
			restPath = "/"
		}
	} else if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		token = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		restPath = path
	}
	if token == "" {
		return "", cdpToken{}, "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var matchedTok cdpToken
	matched := false
	for k, h := range p.tokens {
		if len(k) == len(token) && subtle.ConstantTimeCompare([]byte(k), []byte(token)) == 1 {
			matchedTok = h
			matched = true
		}
	}
	if !matched {
		return "", cdpToken{}, "", false
	}
	return token, matchedTok, restPath, true
}

// checkOwner applies the socket-owner rule (see cdpProxy) to a request
// authenticated with tok. nil owner (shared layout) admits every request.
func (p *cdpProxy) checkOwner(r *http.Request, tok cdpToken) error {
	if p.owner == nil {
		return nil
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return fmt.Errorf("client address %q: %w", r.RemoteAddr, err)
	}
	la, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	ta, ok := la.(*net.TCPAddr)
	if !ok || ta == nil {
		return errors.New("no local address for the connection")
	}
	uid, err := p.owner(netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port()), netip.AddrPortFrom(ta.AddrPort().Addr().Unmap(), ta.AddrPort().Port()))
	if err != nil {
		return fmt.Errorf("owner of the client socket unknown: %w", err)
	}
	if uid == 0 {
		return nil
	}
	p.b.mu.Lock()
	serving := p.b.priv.UID
	p.b.mu.Unlock()
	if tok.uid != serving {
		return fmt.Errorf("the token was issued for uid %d, the browser now runs as uid %d", tok.uid, serving)
	}
	if uid != serving {
		return fmt.Errorf("client socket owned by uid %d, the browser serves uid %d", uid, serving)
	}
	return nil
}

func (p *cdpProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token, tok, rest, ok := p.authenticate(r)
	if !ok {
		http.Error(w, "unauthorized: valid per-run CDP token required", http.StatusUnauthorized)
		return
	}
	// The token is readable by other uids (/proc/<pid>/cmdline): who connects
	// is checked too, from the kernel's answer.
	if err := p.checkOwner(r, tok); err != nil {
		log.Printf("[browser] CDP proxy refused a client: %v", err)
		http.Error(w, "forbidden: this client may not drive the shared browser", http.StatusForbidden)
		return
	}
	holder := tok.holder
	// Enforce operator lock and active lease at the CDP proxy layer too so
	// even a leaked per-run token cannot bypass operator control.
	p.b.mu.Lock()
	now := p.b.now()
	conn := p.b.conn
	opActive := p.b.operatorActiveLocked(now)
	leaseBlocked := p.b.lease.holder != "" && p.b.lease.holder != holder && p.b.lease.activeLocked(now)
	p.b.mu.Unlock()
	if opActive {
		http.Error(w, "forbidden: human operator holds control of the shared browser", http.StatusForbidden)
		return
	}
	if leaseBlocked {
		http.Error(w, "forbidden: shared browser lease held by another run", http.StatusForbidden)
		return
	}
	if conn == nil {
		http.Error(w, "shared browser is not running", http.StatusServiceUnavailable)
		return
	}

	if websocket.IsWebSocketUpgrade(r) {
		p.handleWS(w, r, token, tok, conn)
		return
	}

	switch rest {
	case "/json/version":
		wsURL := fmt.Sprintf("ws://%s/cdp/%s/devtools/browser", p.addr, token)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Browser":              "ARTEX-Shared-Browser",
			"Protocol-Version":     "1.3",
			"webSocketDebuggerUrl": wsURL,
		})
	case "/json", "/json/list":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]any{})
	default:
		http.NotFound(w, r)
	}
}

func (p *cdpProxy) handleWS(w http.ResponseWriter, r *http.Request, token string, tok cdpToken, conn *cdpConn) {
	holder := tok.holder
	ws, err := p.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()
	ws.SetReadLimit(32 << 20)

	evCh, unsub := conn.SubscribeRawEvents()
	defer unsub()

	var writeMu sync.Mutex
	writeText := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return ws.WriteMessage(websocket.TextMessage, b)
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case <-conn.Done():
				_ = ws.Close()
				return
			case ev, ok := <-evCh:
				if !ok {
					return
				}
				if writeText(ev) != nil {
					return
				}
			}
		}
	}()

	for {
		_, msg, err := ws.ReadMessage()
		if err != nil {
			return
		}
		// Re-check token validity and operator lock on every message.
		p.mu.Lock()
		_, stillValid := p.tokens[token]
		p.mu.Unlock()
		if !stillValid {
			return
		}
		p.b.mu.Lock()
		opActive := p.b.operatorActiveLocked(p.b.now())
		leaseBlocked := p.b.lease.holder != "" && p.b.lease.holder != holder && p.b.lease.activeLocked(p.b.now())
		switched := p.owner != nil && p.b.priv.UID != tok.uid
		p.b.mu.Unlock()
		if opActive || leaseBlocked || switched {
			return
		}
		reply, err := conn.ForwardRaw(r.Context(), msg)
		if err != nil {
			return
		}
		if len(reply) > 0 {
			if writeText(reply) != nil {
				return
			}
		}
	}
}
