package proxy

import (
	"crypto/tls"
	"net"
	"net/http"
	"strings"
)

// ClientCertificateFunc chooses the TLS client certificate the proxy presents
// to a target server that asks for one (mutual TLS). connCtx is the client
// connection the upstream connection is opened for and serverName the target
// host (the SNI, or the host of the request when the client sent no SNI). A
// nil certificate and a nil error present no certificate; an error aborts the
// handshake with the target.
//
// The proxy calls it only for an upstream connection that belongs to exactly
// one client connection: the connection of an intercepted tunnel and, with an
// UpstreamDialer, the client connection's own separate client. The shared
// client (no UpstreamDialer) never presents a certificate, because its pooled
// connections may be reused by another client connection.
type ClientCertificateFunc func(connCtx *ConnContext, serverName string) (*tls.Certificate, error)

// SetClientCertificate installs the client certificate hook; nil presents no
// client certificate (the default).
func (proxy *Proxy) SetClientCertificate(fn ClientCertificateFunc) {
	proxy.clientCertificate = fn
}

// noClientCert is what crypto/tls takes as "send no certificate".
var noClientCert = &tls.Certificate{}

// getClientCertificate returns the GetClientCertificate callback of a TLS
// connection opened for connCtx to serverName; nil when no hook is installed
// or the connection belongs to no single client connection.
func (proxy *Proxy) getClientCertificate(connCtx *ConnContext, serverName string) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	fn := proxy.clientCertificate
	if fn == nil || connCtx == nil {
		return nil
	}
	return func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return proxy.lookupClientCert(fn, connCtx, serverName)
	}
}

// separateClientCertificate is the GetClientCertificate callback of a client
// connection's separate client. Its transport serves every host the
// connection's requests go to, so the target host comes from the request
// being sent (proxyReqCtxKey, carried into the handshake context).
func (proxy *Proxy) separateClientCertificate(connCtx *ConnContext) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	fn := proxy.clientCertificate
	if fn == nil || connCtx == nil {
		return nil
	}
	return func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		req, _ := cri.Context().Value(proxyReqCtxKey).(*http.Request)
		if req == nil || req.URL == nil {
			// The target is unknown: present nothing rather than guess.
			return noClientCert, nil
		}
		return proxy.lookupClientCert(fn, connCtx, req.URL.Hostname())
	}
}

func (proxy *Proxy) lookupClientCert(fn ClientCertificateFunc, connCtx *ConnContext, serverName string) (*tls.Certificate, error) {
	host := normalizeCertHost(serverName)
	if host == "" {
		return noClientCert, nil
	}
	c, err := fn(connCtx, host)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return noClientCert, nil
	}
	return c, nil
}

// normalizeCertHost lower-cases a host and drops a port, brackets and a
// trailing dot.
func normalizeCertHost(h string) string {
	h = strings.TrimSpace(h)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// serverNameOf is the target host of an intercepted tunnel: the client's SNI,
// else the host of the server connection's address.
func serverNameOf(sni, addr string) string {
	if sni != "" {
		return sni
	}
	return addr
}
