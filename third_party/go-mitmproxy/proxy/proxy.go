package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"

	"github.com/lqqyt2423/go-mitmproxy/cert"
	"github.com/lqqyt2423/go-mitmproxy/internal/helper"
	log "github.com/sirupsen/logrus"
)

type Options struct {
	Debug             int
	Addr              string
	StreamLargeBodies int64 // 当请求或响应体大于此字节时，转为 stream 模式
	SslInsecure       bool
	CaRootPath        string
	NewCaFunc         func() (cert.CA, error) //创建 Ca 的函数
	Upstream          string
	LogFilePath       string // Path to write logs to file
}

type Proxy struct {
	Opts    *Options
	Version string
	Addons  []Addon

	entry             *entry
	attacker          *attacker
	webSocketHandler  *webSocketHandler
	shouldIntercept   func(req *http.Request) bool              // req is received by proxy.server
	upstreamProxy     func(req *http.Request) (*url.URL, error) // req is received by proxy.server, not client request
	authProxy         func(res http.ResponseWriter, req *http.Request) (bool, error)
	upstreamDialer    UpstreamDialer
	clientCertificate ClientCertificateFunc
}

// UpstreamDialer opens a TCP connection to a target server on behalf of the
// client connection connCtx (nil when the proxy cannot tell which one). addr is
// the target's host:port. It is called for every connection the proxy opens
// to a target directly; connections to an upstream proxy (Options.Upstream,
// SetUpstreamProxy) are dialed by the proxy itself.
type UpstreamDialer func(ctx context.Context, connCtx *ConnContext, network, addr string) (net.Conn, error)

// proxy.server req context key
var proxyReqCtxKey = new(struct{})

func NewProxy(opts *Options) (*Proxy, error) {
	if opts.StreamLargeBodies <= 0 {
		opts.StreamLargeBodies = 1024 * 1024 * 5 // default: 5mb
	}

	proxy := &Proxy{
		Opts:    opts,
		Version: "1.9.2",
		Addons:  make([]Addon, 0),
	}

	proxy.entry = newEntry(proxy)

	attacker, err := newAttacker(proxy)
	if err != nil {
		return nil, err
	}
	proxy.attacker = attacker

	proxy.webSocketHandler = newWebSocketHandler(proxy)

	return proxy, nil
}

func (proxy *Proxy) AddAddon(addon Addon) {
	proxy.Addons = append(proxy.Addons, addon)
}

func (proxy *Proxy) Start() error {
	go func() {
		if err := proxy.attacker.start(); err != nil {
			log.Error(err)
		}
	}()
	return proxy.entry.start()
}

func (proxy *Proxy) Close() error {
	return proxy.entry.close()
}

func (proxy *Proxy) Shutdown(ctx context.Context) error {
	return proxy.entry.shutdown(ctx)
}

func (proxy *Proxy) GetCertificate() x509.Certificate {
	return *proxy.attacker.ca.GetRootCA()
}

func (proxy *Proxy) GetCertificateByCN(commonName string) (*tls.Certificate, error) {
	return proxy.attacker.ca.GetCert(commonName)
}

func (proxy *Proxy) SetShouldInterceptRule(rule func(req *http.Request) bool) {
	proxy.shouldIntercept = rule
}

func (proxy *Proxy) SetUpstreamProxy(fn func(req *http.Request) (*url.URL, error)) {
	proxy.upstreamProxy = fn
}

func (proxy *Proxy) realUpstreamProxy() func(*http.Request) (*url.URL, error) {
	return func(cReq *http.Request) (*url.URL, error) {
		req := cReq.Context().Value(proxyReqCtxKey).(*http.Request)
		return proxy.getUpstreamProxyUrl(req)
	}
}

func (proxy *Proxy) getUpstreamProxyUrl(req *http.Request) (*url.URL, error) {
	if proxy.upstreamProxy != nil {
		return proxy.upstreamProxy(req)
	}
	if len(proxy.Opts.Upstream) > 0 {
		return url.Parse(proxy.Opts.Upstream)
	}
	cReq := &http.Request{URL: &url.URL{Scheme: "https", Host: req.Host}}
	return http.ProxyFromEnvironment(cReq)
}

func (proxy *Proxy) getUpstreamConn(ctx context.Context, req *http.Request) (net.Conn, error) {
	proxyUrl, err := proxy.getUpstreamProxyUrl(req)
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	address := helper.CanonicalAddr(req.URL)
	if proxyUrl != nil {
		conn, err = helper.GetProxyConn(ctx, proxyUrl, address, proxy.Opts.SslInsecure)
	} else {
		conn, err = proxy.dialTarget(ctx, "tcp", address)
	}
	return conn, err
}

// SetUpstreamDialer installs the function that opens the proxy's direct
// connections to target servers, in place of a plain net.Dialer: a caller can
// decide per client connection which targets may be reached and connect to
// the addresses it chooses. Requests whose upstream connection would be
// shared between client connections (an addon changed the request's host or
// scheme, or set Flow.UseSeparateClient) then use a client of their own
// connection, so a connection opened by the dialer for one client connection
// is never reused for another. nil restores the default dialer.
func (proxy *Proxy) SetUpstreamDialer(fn UpstreamDialer) {
	proxy.upstreamDialer = fn
}

// dialTarget opens a direct connection to a target server.
func (proxy *Proxy) dialTarget(ctx context.Context, network, addr string) (net.Conn, error) {
	if proxy.upstreamDialer == nil {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	connCtx, _ := ctx.Value(connContextKey).(*ConnContext)
	return proxy.upstreamDialer(ctx, connCtx, network, addr)
}

func (proxy *Proxy) SetAuthProxy(fn func(res http.ResponseWriter, req *http.Request) (bool, error)) {
	proxy.authProxy = fn
}
