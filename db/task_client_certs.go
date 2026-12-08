package db

import (
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// certificateBlocksOnly returns the PEM with only its CERTIFICATE blocks, in
// order. It errors when a block is not a certificate (a private key above all,
// so a combined bundle never carries the key into the stored cert_pem) or when
// no certificate is left.
func certificateBlocksOnly(certPEM string) (string, error) {
	var out []byte
	rest := []byte(certPEM)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return "", clientCertErr("the certificate field must contain only CERTIFICATE blocks, found %q; put the private key in the key field", b.Type)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes})...)
	}
	if len(out) == 0 {
		return "", clientCertErr("no PEM CERTIFICATE block in the certificate")
	}
	return string(out), nil
}

// clientCertHostIDNA validates and maps a domain name to its ASCII (punycode)
// form the way a resolver would, so a stored host is exactly what the proxy
// later looks up. It rejects empty labels, bad characters and names that do
// not encode.
var clientCertHostIDNA = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.ValidateLabels(true))

// TaskClientCert is a client certificate a task presents to a target that asks
// for one (mutual TLS, traffic/clientcert.go). The private key is encrypted at
// rest and never leaves the server: the API and this struct carry only the
// certificate's public fields.
type TaskClientCert struct {
	ID          int64     `json:"id"`
	TaskID      int64     `json:"task_id"`
	Host        string    `json:"host"`
	Fingerprint string    `json:"fingerprint"` // SHA-256 of the leaf, hex
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	NotAfter    time.Time `json:"not_after"`
	Note        string    `json:"note,omitempty"`
	Source      string    `json:"source"` // "user" (the operator) | "agent"
	AddedBy     string    `json:"added_by"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// TaskClientCertInput is one upsert: the target host and the PEM certificate
// (leaf first, optionally followed by its intermediates) and unencrypted PEM
// private key.
type TaskClientCertInput struct {
	Host    string
	CertPEM string
	KeyPEM  string
	Note    string
	AddedBy string
	// Source is "agent" for the register_client_cert tool; anything else is
	// the operator ("user"). An agent never replaces the operator's entry.
	Source string
}

// Limits of one entry: a client chain is a few KiB.
const (
	maxClientCertPEM = 64 << 10
	maxClientKeyPEM  = 16 << 10
)

var (
	ErrTaskClientCertInvalid  = errors.New("invalid client certificate")
	ErrTaskClientCertNotFound = errors.New("client certificate not found")
	// ErrTaskClientCertOperatorOwned: an agent tried to replace the entry the
	// operator registered for the host.
	ErrTaskClientCertOperatorOwned = errors.New("the operator registered a client certificate for this host; an agent cannot replace it")
)

func clientCertErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrTaskClientCertInvalid, fmt.Sprintf(format, a...))
}

// NormalizeClientCertHost validates a target host and returns its canonical
// form: an IP literal, or a domain name as its ASCII (punycode) labels, the
// same form the proxy looks up at handshake time. It rejects a port, scheme,
// path, wildcard, control character, empty label or name that does not encode,
// so the gate never admits a host the proxy could never match.
func NormalizeClientCertHost(h string) (string, error) {
	h = strings.TrimSuffix(strings.TrimSpace(h), ".")
	if h == "" {
		return "", clientCertErr("the host is required")
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil {
		return ip.String(), nil
	}
	for _, r := range h {
		if r < 0x20 || r == 0x7f {
			return "", clientCertErr("the host has a control character")
		}
	}
	if strings.ContainsAny(h, "*/:@ \t") {
		return "", clientCertErr("the host must be one exact name or IP address, without a wildcard, port, scheme or path: %q", h)
	}
	ascii, err := clientCertHostIDNA.ToASCII(h)
	if err != nil {
		return "", clientCertErr("not a valid host name %q: %v", h, err)
	}
	if len(ascii) > 253 {
		return "", clientCertErr("the host name is too long")
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" {
			return "", clientCertErr("the host has an empty label: %q", h)
		}
	}
	return strings.ToLower(ascii), nil
}

// parsedClientCert is a validated input.
type parsedClientCert struct {
	host, certPEM, keyPEM string
	fingerprint           string
	subject, issuer       string
	notAfter              time.Time
}

// parseClientCert checks that the certificate and key parse, belong together
// and that the certificate is valid now.
func parseClientCert(in TaskClientCertInput, now time.Time) (parsedClientCert, error) {
	host, err := NormalizeClientCertHost(in.Host)
	if err != nil {
		return parsedClientCert{}, err
	}
	certPEM, keyPEM := strings.TrimSpace(in.CertPEM), strings.TrimSpace(in.KeyPEM)
	if certPEM == "" || keyPEM == "" {
		return parsedClientCert{}, clientCertErr("the certificate and the private key are both required")
	}
	if len(certPEM) > maxClientCertPEM || len(keyPEM) > maxClientKeyPEM {
		return parsedClientCert{}, clientCertErr("the certificate or the key is too large")
	}
	if b, _ := pem.Decode([]byte(keyPEM)); b != nil && (strings.Contains(b.Type, "ENCRYPTED") || b.Headers["Proc-Type"] != "") {
		return parsedClientCert{}, clientCertErr("the private key is encrypted; upload it without a passphrase")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return parsedClientCert{}, clientCertErr("%v", err)
	}
	leaf := pair.Leaf
	if leaf == nil {
		return parsedClientCert{}, clientCertErr("the certificate has no leaf")
	}
	// Keep only the CERTIFICATE blocks for storage. tls.X509KeyPair accepts a
	// combined bundle whose cert_pem also carries the PRIVATE KEY block; storing
	// cert_pem verbatim would then write the key to the unencrypted column. Any
	// non-certificate block (a key above all) makes it return an error.
	certPEM, err = certificateBlocksOnly(certPEM)
	if err != nil {
		return parsedClientCert{}, err
	}
	if now.Before(leaf.NotBefore) {
		return parsedClientCert{}, clientCertErr("the certificate is not valid before %s", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if !now.Before(leaf.NotAfter) {
		return parsedClientCert{}, clientCertErr("the certificate expired on %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	sum := sha256.Sum256(leaf.Raw)
	return parsedClientCert{
		host: host, certPEM: certPEM, keyPEM: keyPEM,
		fingerprint: hex.EncodeToString(sum[:]),
		subject:     leaf.Subject.String(), issuer: leaf.Issuer.String(),
		notAfter: leaf.NotAfter,
	}, nil
}

const taskClientCertCols = `id, task_id, host, fingerprint, subject, issuer, not_after, note, source, added_by, created_at, updated_at`

func scanTaskClientCert(sc interface{ Scan(...any) error }) (TaskClientCert, error) {
	var c TaskClientCert
	err := sc.Scan(&c.ID, &c.TaskID, &c.Host, &c.Fingerprint, &c.Subject, &c.Issuer, &c.NotAfter, &c.Note, &c.Source, &c.AddedBy, &c.CreatedAt, &c.UpdatedAt)
	return c, err
}

// UpsertTaskClientCert stores the task's certificate for a host, replacing the
// one it had.
func (d *DB) UpsertTaskClientCert(taskID int64, in TaskClientCertInput) (TaskClientCert, error) {
	if taskID <= 0 {
		return TaskClientCert{}, clientCertErr("invalid task")
	}
	p, err := parseClientCert(in, time.Now())
	if err != nil {
		return TaskClientCert{}, err
	}
	key, err := sealSecret(colClientCertKey, p.keyPEM)
	if err != nil {
		return TaskClientCert{}, err
	}
	source := "user"
	if in.Source == "agent" {
		source = "agent"
	}
	// An operator upload replaces any entry; an agent's only replaces an
	// agent's (the WHERE leaves an operator row untouched and returns no row).
	c, err := scanTaskClientCert(d.QueryRow(`
		INSERT INTO task_client_certs (task_id, host, cert_pem, key_pem, fingerprint, subject, issuer, not_after, note, source, added_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (task_id, host) DO UPDATE
		SET cert_pem = EXCLUDED.cert_pem, key_pem = EXCLUDED.key_pem, fingerprint = EXCLUDED.fingerprint,
		    subject = EXCLUDED.subject, issuer = EXCLUDED.issuer, not_after = EXCLUDED.not_after,
		    note = EXCLUDED.note, source = EXCLUDED.source, added_by = EXCLUDED.added_by, updated_at = now()
		WHERE EXCLUDED.source = 'user' OR task_client_certs.source = 'agent'
		RETURNING `+taskClientCertCols,
		taskID, p.host, p.certPEM, key, p.fingerprint, p.subject, p.issuer, p.notAfter, strings.TrimSpace(in.Note), source, in.AddedBy))
	if errors.Is(err, sql.ErrNoRows) {
		return TaskClientCert{}, ErrTaskClientCertOperatorOwned
	}
	return c, err
}

// TaskClientCerts lists a task's certificates by host, without their keys.
func (d *DB) TaskClientCerts(taskID int64) ([]TaskClientCert, error) {
	rows, err := d.Query(`SELECT `+taskClientCertCols+` FROM task_client_certs WHERE task_id = $1 ORDER BY host`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskClientCert{}
	for rows.Next() {
		c, err := scanTaskClientCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteTaskClientCert removes one entry; taskID scopes the delete so a stale
// request cannot cross tasks.
func (d *DB) DeleteTaskClientCert(taskID, id int64) error {
	tag, err := d.Exec(`DELETE FROM task_client_certs WHERE id = $1 AND task_id = $2`, id, taskID)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return ErrTaskClientCertNotFound
	}
	return nil
}

// TaskClientCertFor returns the certificate with its private key that the task
// presents to host; nil, nil when it has none. An expired certificate is
// returned as stored: the target decides.
func (d *DB) TaskClientCertFor(taskID int64, host string) (*tls.Certificate, error) {
	h, err := NormalizeClientCertHost(host)
	if err != nil || taskID <= 0 {
		return nil, nil
	}
	var certPEM, keyPEM string
	err = d.QueryRow(`SELECT cert_pem, key_pem FROM task_client_certs WHERE task_id = $1 AND host = $2`, taskID, h).Scan(&certPEM, &keyPEM)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if keyPEM, err = openSecret(colClientCertKey, keyPEM); err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("stored client certificate of task %d for %s: %w", taskID, h, err)
	}
	return &pair, nil
}

// Thin wrappers on ExplorationStore: the agent tools hold the task's
// exploration store.

func (s *ExplorationStore) UpsertTaskClientCert(taskID int64, in TaskClientCertInput) (TaskClientCert, error) {
	return s.db.UpsertTaskClientCert(taskID, in)
}

func (s *ExplorationStore) TaskClientCerts(taskID int64) ([]TaskClientCert, error) {
	return s.db.TaskClientCerts(taskID)
}
