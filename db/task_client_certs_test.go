package db

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// clientCertPEM returns a self-signed client certificate valid from nb to na
// and its key, both PEM.
func clientCertPEM(t *testing.T, cn string, nb, na time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    nb, NotAfter: na,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}))
}

func TestNormalizeClientCertHost(t *testing.T) {
	ok := map[string]string{
		"API.Example.com":       "api.example.com",
		" api.example.com.":     "api.example.com",
		"10.0.0.1":              "10.0.0.1",
		"[2001:db8::1]":         "2001:db8::1",
		"bücher.example":        "xn--bcher-kva.example", // unicode → punycode
		"XN--BCHER-KVA.example": "xn--bcher-kva.example",
	}
	for in, want := range ok {
		if got, err := NormalizeClientCertHost(in); err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "*.example.com", "api.example.com:443", "https://api.example.com", "a/b", "u@h",
		"a..b.example",  // empty label
		"a.example\x00", // control character
		"-bad.example",  // leading hyphen label
		"..",            // nothing but dots
	} {
		if _, err := NormalizeClientCertHost(in); !errors.Is(err, ErrTaskClientCertInvalid) {
			t.Errorf("%q: want invalid, got %v", in, err)
		}
	}
}

// The certificate field must hold only CERTIFICATE blocks, so a combined PEM
// bundle (certificate + private key) can never carry the key into the
// unencrypted cert_pem column: it is refused, with a message telling the user
// to split the fields. A fullchain of several CERTIFICATE blocks is kept.
func TestParseClientCertRejectsKeyInCertField(t *testing.T) {
	now := time.Now()
	cert, key := clientCertPEM(t, "bundle", now.Add(-time.Hour), now.Add(time.Hour))
	if _, err := parseClientCert(TaskClientCertInput{Host: "h.example", CertPEM: cert + key, KeyPEM: key}, now); !errors.Is(err, ErrTaskClientCertInvalid) || !strings.Contains(err.Error(), "CERTIFICATE") {
		t.Fatalf("a cert field carrying a private key: want invalid, got %v", err)
	}
	if _, err := parseClientCert(TaskClientCertInput{Host: "h.example", CertPEM: key, KeyPEM: key}, now); !errors.Is(err, ErrTaskClientCertInvalid) {
		t.Fatalf("a cert field with only a key: want invalid, got %v", err)
	}
	// A two-certificate chain keeps both blocks.
	cert2, _ := clientCertPEM(t, "chain-intermediate", now.Add(-time.Hour), now.Add(time.Hour))
	p, err := parseClientCert(TaskClientCertInput{Host: "h.example", CertPEM: cert + cert2, KeyPEM: key}, now)
	if err != nil {
		t.Fatalf("a certificate chain should parse: %v", err)
	}
	if strings.Count(p.certPEM, "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("the chain lost a certificate block:\n%s", p.certPEM)
	}
}

func TestParseClientCert(t *testing.T) {
	now := time.Now()
	cert, key := clientCertPEM(t, "ok", now.Add(-time.Hour), now.Add(time.Hour))
	_, otherKey := clientCertPEM(t, "other", now.Add(-time.Hour), now.Add(time.Hour))
	expired, expiredKey := clientCertPEM(t, "old", now.Add(-2*time.Hour), now.Add(-time.Hour))
	future, futureKey := clientCertPEM(t, "new", now.Add(time.Hour), now.Add(2*time.Hour))

	p, err := parseClientCert(TaskClientCertInput{Host: "API.example.com", CertPEM: cert, KeyPEM: key}, now)
	if err != nil {
		t.Fatal(err)
	}
	if p.host != "api.example.com" || len(p.fingerprint) != 64 || p.subject != "CN=ok" {
		t.Fatalf("parsed %+v", p)
	}
	encrypted := "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
	for name, in := range map[string]TaskClientCertInput{
		"no key":         {Host: "h", CertPEM: cert},
		"no cert":        {Host: "h", KeyPEM: key},
		"mismatched key": {Host: "h", CertPEM: cert, KeyPEM: otherKey},
		"expired":        {Host: "h", CertPEM: expired, KeyPEM: expiredKey},
		"not yet valid":  {Host: "h", CertPEM: future, KeyPEM: futureKey},
		"encrypted key":  {Host: "h", CertPEM: cert, KeyPEM: encrypted},
		"garbage":        {Host: "h", CertPEM: "x", KeyPEM: "y"},
		"too large":      {Host: "h", CertPEM: cert + strings.Repeat("A", maxClientCertPEM), KeyPEM: key},
	} {
		if _, err := parseClientCert(in, now); !errors.Is(err, ErrTaskClientCertInvalid) {
			t.Errorf("%s: want invalid, got %v", name, err)
		}
	}
}

func TestTaskClientCerts(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("no PostgreSQL: %v", err)
	}
	defer d.Close()
	a, err := d.CreateTask("client certs a", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.CreateTask("client certs b", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(a.ID); _ = d.DeleteTask(b.ID) })

	now := time.Now()
	cert, key := clientCertPEM(t, "first", now.Add(-time.Hour), now.Add(time.Hour))
	c, err := d.UpsertTaskClientCert(a.ID, TaskClientCertInput{Host: "MTLS.example.com", CertPEM: cert, KeyPEM: key, Note: "n", AddedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Host != "mtls.example.com" || c.Subject != "CN=first" || c.AddedBy != "op" || c.TaskID != a.ID {
		t.Fatalf("stored %+v", c)
	}

	// The key is encrypted at rest; the certificate is not.
	var rawKey, rawCert string
	if err := d.QueryRow(`SELECT key_pem, cert_pem FROM task_client_certs WHERE id=$1`, c.ID).Scan(&rawKey, &rawCert); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(rawKey) || strings.Contains(rawKey, "PRIVATE KEY") {
		t.Fatalf("key stored in clear: %.40q", rawKey)
	}
	if !strings.Contains(rawCert, "BEGIN CERTIFICATE") {
		t.Fatal("certificate not stored as PEM")
	}

	// The lookup returns the pair for the task and host, and nothing for
	// another task or host.
	pair, err := d.TaskClientCertFor(a.ID, "mtls.example.com.")
	if err != nil || pair == nil || pair.Leaf == nil || pair.Leaf.Subject.CommonName != "first" {
		t.Fatalf("lookup: %v %v", pair, err)
	}
	for _, q := range []struct {
		task int64
		host string
	}{{b.ID, "mtls.example.com"}, {a.ID, "other.example.com"}, {a.ID, ""}, {0, "mtls.example.com"}} {
		if p, err := d.TaskClientCertFor(q.task, q.host); err != nil || p != nil {
			t.Errorf("lookup %d %q: %v %v, want none", q.task, q.host, p, err)
		}
	}

	// A second upload for the same host replaces the first.
	cert2, key2 := clientCertPEM(t, "second", now.Add(-time.Hour), now.Add(time.Hour))
	c2, err := d.UpsertTaskClientCert(a.ID, TaskClientCertInput{Host: "mtls.example.com", CertPEM: cert2, KeyPEM: key2, AddedBy: "op2"})
	if err != nil || c2.ID != c.ID || c2.Subject != "CN=second" || c2.Fingerprint == c.Fingerprint {
		t.Fatalf("replace: %+v %v", c2, err)
	}
	list, err := d.TaskClientCerts(a.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %+v %v", list, err)
	}

	// A delete is scoped to its task.
	if err := d.DeleteTaskClientCert(b.ID, c.ID); !errors.Is(err, ErrTaskClientCertNotFound) {
		t.Fatalf("cross-task delete: %v", err)
	}
	if err := d.DeleteTaskClientCert(a.ID, c.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := d.TaskClientCerts(a.ID); len(list) != 0 {
		t.Fatalf("after delete: %+v", list)
	}

	// Invalid input never reaches the table.
	if _, err := d.UpsertTaskClientCert(a.ID, TaskClientCertInput{Host: "*.example.com", CertPEM: cert, KeyPEM: key}); !errors.Is(err, ErrTaskClientCertInvalid) {
		t.Fatalf("wildcard host: %v", err)
	}
}
