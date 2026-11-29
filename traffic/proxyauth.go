package traffic

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
)

// Recording proxy authentication.
//
// The recording proxy forwards whatever it is asked to, from the scanner's IP
// and with upstream TLS verification off. Reachable from a network it is an
// open proxy. It therefore asks for Proxy-Authorization Basic credentials:
//
//   - The password is random per boot unless ARTEX_PROXY_PASSWORD sets one.
//     ProxyAddr hands it to everything ARTEX starts itself (agent Bash env,
//     WebFetch, http custom tools, enrich, replay), so they need no setup.
//   - The user name is not checked: the pace marker (egress.PaceUser) travels
//     in it, and an operator's browser may send any name.
//   - Mode "on" (the default) lets loopback clients in without credentials:
//     the browser MCP and the shared browser get the proxy through Chromium's
//     --proxy-server, which carries no credentials, and they connect from
//     127.0.0.1. A client on any other address, including the Docker bridge
//     gateway through which a published port arrives, must authenticate.
//   - "strict" asks every client, loopback included; the browser capture path
//     then fails (407) and only credentialed clients are recorded.
//   - "off" restores the unauthenticated proxy. Only for a proxy bound to
//     loopback on a host you trust.
//
// The credential never goes into a log line: the proxy address is logged and
// shown without its userinfo (server.proxyWithoutCredentials).

const (
	// ProxyAuthEnv selects the mode: on (default), strict, off.
	ProxyAuthEnv = "ARTEX_PROXY_AUTH"
	// ProxyPasswordEnv sets a fixed password, for an operator's own browser or
	// tools outside ARTEX. Unset, a random one is drawn per boot.
	ProxyPasswordEnv = "ARTEX_PROXY_PASSWORD"
	// ProxyAuthUser is the user name ARTEX puts in the proxy URL it hands out.
	ProxyAuthUser = "artex"
)

// ProxyAuthMode is the recording proxy's authentication mode.
type ProxyAuthMode int

const (
	// ProxyAuthOn requires credentials from every non-loopback client.
	ProxyAuthOn ProxyAuthMode = iota
	// ProxyAuthStrict requires credentials from every client.
	ProxyAuthStrict
	// ProxyAuthOff requires nothing.
	ProxyAuthOff
)

func (m ProxyAuthMode) String() string {
	switch m {
	case ProxyAuthStrict:
		return "strict"
	case ProxyAuthOff:
		return "off"
	}
	return "on"
}

// ProxyAuth is the recording proxy's authentication configuration.
type ProxyAuth struct {
	Mode     ProxyAuthMode
	Password string
}

// ProxyAuthFromEnv reads ARTEX_PROXY_AUTH and ARTEX_PROXY_PASSWORD. An
// unrecognized mode falls back to "on" (fail closed) with a warning.
func ProxyAuthFromEnv() ProxyAuth {
	a := ProxyAuth{Mode: ProxyAuthOn, Password: strings.TrimSpace(os.Getenv(ProxyPasswordEnv))}
	switch raw := strings.ToLower(strings.TrimSpace(os.Getenv(ProxyAuthEnv))); raw {
	case "", "1", "true", "on", "yes":
	case "strict", "all":
		a.Mode = ProxyAuthStrict
	case "0", "false", "off", "no":
		a.Mode = ProxyAuthOff
	default:
		slog.Warn("[traffic] unrecognized proxy auth mode, using on", "env", ProxyAuthEnv, "value", raw)
	}
	if a.Password == "" {
		a.Password = randomProxyPassword()
	}
	return a
}

func randomProxyPassword() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic("traffic: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// SetProxyAuth replaces the proxy's authentication configuration. It takes
// effect on the next request the proxy entry sees. Open installs mode on with
// a random password.
func (t *Traffic) SetProxyAuth(a ProxyAuth) {
	if a.Mode != ProxyAuthOff && a.Password == "" {
		a.Password = randomProxyPassword()
	}
	t.auth.Store(&a)
}

// ProxyAuthMode reports the current mode. A Traffic with no configuration
// (the zero value) reports off.
func (t *Traffic) ProxyAuthMode() ProxyAuthMode {
	if a := t.auth.Load(); a != nil {
		return a.Mode
	}
	return ProxyAuthOff
}

// authorize is the go-mitmproxy entry authentication hook. It runs for each
// CONNECT and each plain-HTTP proxied request; requests inside an intercepted
// tunnel ride on the CONNECT that was already authorized. The returned error
// is logged by go-mitmproxy and carries no credential.
func (t *Traffic) authorize(_ http.ResponseWriter, req *http.Request) (bool, error) {
	a := t.auth.Load()
	if a == nil || a.Mode == ProxyAuthOff {
		return true, nil
	}
	if a.Mode == ProxyAuthOn && isLoopbackAddr(req.RemoteAddr) {
		return true, nil
	}
	if proxyPasswordMatches(req.Header.Get("Proxy-Authorization"), a.Password) {
		return true, nil
	}
	host, _, _ := net.SplitHostPort(req.RemoteAddr)
	return false, errors.New("missing or wrong proxy credentials from " + host)
}

// proxyPasswordMatches reports whether a Proxy-Authorization value is Basic
// credentials carrying password, in constant time. The user name is ignored.
func proxyPasswordMatches(header, password string) bool {
	if password == "" {
		return false
	}
	scheme, enc, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return false
	}
	_, pw, ok := strings.Cut(string(dec), ":")
	return ok && subtle.ConstantTimeCompare([]byte(pw), []byte(password)) == 1
}

func isLoopbackAddr(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
