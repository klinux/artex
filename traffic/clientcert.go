package traffic

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"log/slog"

	"github.com/klinux/artex/db"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Client certificates for mutual TLS with a target.
//
// A target that asks for a client certificate gets the one registered for the
// task that owns the client connection and the target host (db.TaskClientCert).
// The private key never reaches the agents: the proxy presents the
// certificate on its own upstream connection, and the agent talks to the
// proxy as for any other host.
//
// The owner comes from the connection's attribution (attribution.go), so a
// certificate is presented only while per-task isolation is in audit or on
// mode. Without attribution (off), or for a connection that is not one
// task's (untasked, unattributed, unknown, a conversation), nothing is
// presented: no task can present another task's certificate. In on mode the
// gate has admitted the target before the upstream handshake, so a
// certificate only ever goes to a target the task may reach.
//
// go-mitmproxy calls the hook only for an upstream connection of exactly one
// client connection, and only when the target asks for a certificate.

// ClientCertLookup returns the client certificate registered for host in a
// task's scope; nil, nil when there is none.
type ClientCertLookup func(scope db.TargetScopeRef, host string) (*tls.Certificate, error)

// SetClientCertLookup installs the lookup of client certificates; nil
// presents none.
func (t *Traffic) SetClientCertLookup(fn ClientCertLookup) {
	if fn == nil {
		t.certLookup.Store(nil)
		return
	}
	t.certLookup.Store(&fn)
}

// clientCertificate is the go-mitmproxy client certificate hook.
func (t *Traffic) clientCertificate(connCtx *mproxy.ConnContext, host string) (*tls.Certificate, error) {
	p := t.certLookup.Load()
	if p == nil || connCtx == nil {
		return nil, nil
	}
	ca := t.clientState(connCtx.ClientConn)
	if ca == nil || !ca.looked || !ca.attr.Attributed() || ca.attr.Scope.TaskID <= 0 {
		return nil, nil
	}
	c, err := (*p)(ca.attr.Scope, host)
	if err != nil {
		slog.Error("[traffic] client certificate lookup failed: the handshake with the target is aborted", "task", ca.attr.Scope.TaskID, "host", host, "err", err)
		return nil, err
	}
	if c == nil {
		return nil, nil
	}
	slog.Info("[traffic] presenting a client certificate to the target", "task", ca.attr.Scope.TaskID, "host", host, "sha256", certFingerprint(c))
	return c, nil
}

// certFingerprint is the SHA-256 of a certificate's leaf, hex; "" when it has none.
func certFingerprint(c *tls.Certificate) string {
	if c == nil || len(c.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(c.Certificate[0])
	return hex.EncodeToString(sum[:])
}
