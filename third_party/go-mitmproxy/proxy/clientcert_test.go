package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func newClientCert(t *testing.T, cn string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	handleError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	handleError(t, err)
	leaf, err := x509.ParseCertificate(der)
	handleError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// clientCertTestAddon sends requests for from.test to mtls.test, which makes
// them use the client connection's separate client.
type clientCertTestAddon struct{ BaseAddon }

func (*clientCertTestAddon) Request(f *Flow) {
	if f.Request.URL.Hostname() == "from.test" {
		f.Request.URL.Host = "mtls.test"
	}
}

func TestClientCertificate(t *testing.T) {
	good, goodLeaf := newClientCert(t, "good-client")
	pool := x509.NewCertPool()
	pool.AddCert(goodLeaf)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	defer srv.Close()
	target := srv.Listener.Addr().String()

	p, err := NewProxy(&Options{Addr: "127.0.0.1:0", SslInsecure: true})
	handleError(t, err)
	p.AddAddon(&clientCertTestAddon{})
	p.SetUpstreamDialer(func(ctx context.Context, _ *ConnContext, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, target)
	})
	var mu sync.Mutex
	var asked []string
	p.SetClientCertificate(func(connCtx *ConnContext, host string) (*tls.Certificate, error) {
		if connCtx == nil {
			t.Error("the hook got no client connection")
		}
		mu.Lock()
		asked = append(asked, host)
		mu.Unlock()
		switch host {
		case "mtls.test":
			return &good, nil
		case "broken.test":
			return nil, errors.New("lookup failed")
		}
		return nil, nil
	})
	pln, err := net.Listen("tcp", "127.0.0.1:0")
	handleError(t, err)
	p.entry.server.Addr = pln.Addr().String()
	go func() { _ = p.entry.server.Serve(&wrapListener{Listener: pln, proxy: p}) }()
	go func() { _ = p.attacker.start() }()
	defer p.Close()
	proxyURL, _ := url.Parse("http://" + pln.Addr().String())
	get := func(u string) (int, string) {
		t.Helper()
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}}
		res, err := c.Get(u)
		if err != nil {
			return 0, err.Error()
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}

	// The intercepted tunnel presents the certificate the hook chose.
	if code, body := get("https://MTLS.test:443/"); code != 200 || body != "good-client" {
		t.Fatalf("mtls: %d %q", code, body)
	}
	// No certificate for the host: the server refuses the handshake.
	if code, _ := get("https://other.test/"); code == 200 {
		t.Fatal("other.test: got 200 without a client certificate")
	}
	// A failing lookup aborts the handshake.
	if code, _ := get("https://broken.test/"); code == 200 {
		t.Fatal("broken.test: got 200 although the lookup failed")
	}
	// A request an addon sent to another host goes through the separate
	// client, which asks for the certificate of the host it is sent to.
	if code, body := get("https://from.test/"); code != 200 || body != "good-client" {
		t.Fatalf("separate client: %d %q", code, body)
	}

	mu.Lock()
	defer mu.Unlock()
	want := map[string]bool{"mtls.test": true, "other.test": true, "broken.test": true}
	for _, h := range asked {
		delete(want, h)
	}
	if len(want) != 0 {
		t.Fatalf("hook never asked for %v (asked %v)", want, asked)
	}
}

// CONNECT A with SNI B must not make the proxy present B's certificate to A:
// the certificate is chosen by the dialed destination, not the client SNI.
func TestClientCertificateSNISpoof(t *testing.T) {
	good, goodLeaf := newClientCert(t, "spoof-client")

	// The upstream only requests (does not require) a client certificate and
	// reports how many it received, so the handshake succeeds either way.
	reqPool := x509.NewCertPool()
	reqPool.AddCert(goodLeaf)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strconv.Itoa(len(r.TLS.PeerCertificates)))
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, ClientCAs: reqPool}
	srv.StartTLS()
	defer srv.Close()
	target := srv.Listener.Addr().String()

	p, err := NewProxy(&Options{Addr: "127.0.0.1:0", SslInsecure: true})
	handleError(t, err)
	var mu sync.Mutex
	var asked []string
	p.SetClientCertificate(func(_ *ConnContext, host string) (*tls.Certificate, error) {
		mu.Lock()
		asked = append(asked, host)
		mu.Unlock()
		if host == "mtls.test" { // the spoofed SNI
			return &good, nil
		}
		return nil, nil
	})
	pln, err := net.Listen("tcp", "127.0.0.1:0")
	handleError(t, err)
	p.entry.server.Addr = pln.Addr().String()
	go func() { _ = p.entry.server.Serve(&wrapListener{Listener: pln, proxy: p}) }()
	go func() { _ = p.attacker.start() }()
	defer p.Close()

	// CONNECT to the real target, but offer SNI mtls.test on the inner TLS.
	raw, err := net.Dial("tcp", pln.Addr().String())
	handleError(t, err)
	defer raw.Close()
	if _, err := io.WriteString(raw, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := make([]byte, 4096)
	if _, err := raw.Read(br); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(br), " 200 ") {
		t.Fatalf("CONNECT not accepted: %q", br)
	}
	tconn := tls.Client(raw, &tls.Config{ServerName: "mtls.test", InsecureSkipVerify: true})
	if err := tconn.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tconn, "GET / HTTP/1.1\r\nHost: mtls.test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := io.ReadAll(tconn)
	handleError(t, err)
	if !strings.HasSuffix(strings.TrimSpace(string(resp)), "0") {
		t.Fatalf("a certificate was presented on a spoofed SNI; upstream saw a peer certificate: %q", resp)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, h := range asked {
		if h == "mtls.test" {
			t.Fatalf("the hook was asked by the client SNI, not the dialed host: %v", asked)
		}
	}
}

func TestClientCertificateOff(t *testing.T) {
	p, err := NewProxy(&Options{Addr: "127.0.0.1:0"})
	handleError(t, err)
	if p.getClientCertificate(&ConnContext{}, "x.test") != nil {
		t.Fatal("no hook: want no callback")
	}
	p.SetClientCertificate(func(*ConnContext, string) (*tls.Certificate, error) { return nil, nil })
	if p.getClientCertificate(nil, "x.test") != nil {
		t.Fatal("no client connection: want no callback")
	}
	if p.separateClientCertificate(nil) != nil {
		t.Fatal("no client connection: want no separate callback")
	}
}

func TestNormalizeCertHost(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM":     "example.com",
		"example.com:443": "example.com",
		"example.com.":    "example.com",
		"[::1]:8443":      "::1",
		"10.0.0.1":        "10.0.0.1",
		"":                "",
	} {
		if got := normalizeCertHost(in); got != want {
			t.Errorf("normalizeCertHost(%q) = %q, want %q", in, got, want)
		}
	}
}
