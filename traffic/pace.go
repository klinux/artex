package traffic

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// paceWaitMax bounds the pacing wait of one request. Past it the request is
// sent unpaced: pacing never blocks a command indefinitely.
const paceWaitMax = 30 * time.Second

// Requestheaders runs for every request the proxy sees: the CONNECT that opens
// a tunnel, each request inside an intercepted tunnel, and each plain-HTTP
// request. A Proxy-Authorization header is only ever meant for the recording
// proxy (clients send the proxy URL's userinfo there; the entry checked it,
// proxyauth.go): it is dropped here, before anything is forwarded, and never
// reaches the target or the recording. When it carries the pace marker
// (egress.PaceUser), the client connection is marked; every request on it,
// including those inside its tunnel, is then paced by the current noise
// profile before it goes upstream. Unmarked connections are not paced here.
func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f.Request == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return
	}
	id := f.ConnContext.ClientConn.Id
	if s.t != nil {
		s.attribute(f)
	}
	if egress.IsPaceMarker(f.Request.Header.Get("Proxy-Authorization")) {
		s.paced.Store(id, struct{}{})
	}
	f.Request.Header.Del("Proxy-Authorization")
	if f.Request.Method == http.MethodConnect || f.Request.URL == nil {
		return
	}
	if _, marked := s.paced.Load(id); marked {
		pace(f)
	}
}

// ClientDisconnected forgets a closed connection's mark, and asks for a sweep
// of the request snapshots its flows may have left (rewrite_flow.go).
func (s *sink) ClientDisconnected(c *mproxy.ClientConn) {
	if c != nil {
		s.paced.Delete(c.Id)
	}
	if s.t != nil {
		s.t.forgetClient(c)
		s.t.snaps.requestSweep()
	}
}

// pace waits for the request's host under the current noise profile, bounded
// by paceWaitMax and by the request's own context. Off returns at once.
func pace(f *mproxy.Flow) {
	ctx := context.Background()
	if raw := f.Request.Raw(); raw != nil {
		ctx = raw.Context()
	}
	ctx, cancel := context.WithTimeout(ctx, paceWaitMax)
	defer cancel()
	host := egress.HostKey(f.Request.URL)
	if err := egress.Wait(ctx, host); err != nil {
		slog.Warn("[traffic] pacing request stopped waiting, sending unpaced", "host", host, "err", err)
	}
}

// attribute looks up (once per client connection) and reports the task
// attribution of a CONNECT or plain-HTTP request (design 5.7, P2a: observe
// only). A request inside an intercepted tunnel is not reported again: its
// CONNECT was, with the same destination and the same owner.
//
// TODO(P2b): gate here. A CONNECT and each plain-HTTP request of an
// attributed connection is decided with the scope's target gate (D7: no
// derived exemptions), answering 403 with the platform code; an unknown or
// unattributed policed owner is refused (407/403).
func (s *sink) attribute(f *mproxy.Flow) {
	attr, looked := s.t.clientAttribution(f)
	if !looked || f.ConnContext.ClientConn.Tls || f.Request.URL == nil {
		return
	}
	switch {
	case f.Request.Method == http.MethodConnect:
		s.t.observe(ConnConnect, f.Request.URL.Host, attr, looked)
	default:
		s.t.observe(ConnHTTP, hostPort(f.Request.URL), attr, looked)
	}
}

// hostPort is the URL's host:port with the scheme's default port.
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "wss") {
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}
