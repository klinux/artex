package traffic

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klinux/artex/db"
)

func testClientCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// mtlsServer requires a client certificate signed by (here: equal to) cert
// and answers with its common name.
func mtlsServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
}

func fetch(c *http.Client, u string) (int, string) {
	res, err := c.Get(u)
	if err != nil {
		return 0, err.Error()
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

type certLookupRec struct {
	mu    sync.Mutex
	calls []string
}

func (r *certLookupRec) lookup(owner int64, cert *tls.Certificate) ClientCertLookup {
	return func(scope db.TargetScopeRef, host string) (*tls.Certificate, error) {
		r.mu.Lock()
		r.calls = append(r.calls, host)
		r.mu.Unlock()
		if scope.TaskID == owner && host == "localhost" {
			return cert, nil
		}
		return nil, nil
	}
}

func (r *certLookupRec) n() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

// The proxy presents the certificate registered for the connection's task and
// the target host; another task's connection presents nothing.
func TestClientCertPresentedForOwningTask(t *testing.T) {
	cert := testClientCert(t, "task-42-client")
	target := mtlsServer(t, cert)
	tr, _, _ := startProxy(t)
	rec := &certLookupRec{}
	tr.SetClientCertLookup(rec.lookup(42, &cert))

	tr.SetAttributor(&fakeAttributor{attr: taskAttr(42)})
	if code, body := fetch(proxyClient(t, tr, tr.ProxyAddr()), target+"/"); code != 200 || body != "task-42-client" {
		t.Fatalf("task 42: %d %q", code, body)
	}

	tr.SetAttributor(&fakeAttributor{attr: taskAttr(43)})
	if code, body := fetch(proxyClient(t, tr, tr.ProxyAddr()), target+"/"); code == 200 {
		t.Fatalf("task 43 got through with task 42's certificate: %q", body)
	}
	if rec.n() == 0 {
		t.Fatal("the lookup was never asked")
	}
}

// Without a task attribution the lookup is never asked: isolation off, an
// unattributed owner (even one naming a task) and a conversation.
func TestClientCertNotPresentedWithoutTask(t *testing.T) {
	cert := testClientCert(t, "c")
	target := mtlsServer(t, cert)
	for name, attr := range map[string]*Attribution{
		"off":          nil,
		"unattributed": {Class: OwnerUnattributed, UID: 20009, Scope: db.TargetScopeRef{TaskID: 42}},
		"untasked":     {Class: OwnerUntasked, UID: 10001},
		"conversation": {Class: OwnerTask, UID: 20001, Scope: db.TargetScopeRef{ConversationID: 42}},
	} {
		t.Run(name, func(t *testing.T) {
			tr, _, _ := startProxy(t)
			rec := &certLookupRec{}
			tr.SetClientCertLookup(func(scope db.TargetScopeRef, host string) (*tls.Certificate, error) {
				rec.lookup(0, nil)(scope, host)
				return &cert, nil
			})
			if attr != nil {
				tr.SetAttributor(&fakeAttributor{attr: *attr})
			}
			if code, _ := fetch(proxyClient(t, tr, tr.ProxyAddr()), target+"/"); code == 200 {
				t.Fatal("a certificate was presented")
			}
			if n := rec.n(); n != 0 {
				t.Fatalf("lookup asked %d times", n)
			}
		})
	}
}
