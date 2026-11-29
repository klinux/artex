package traffic

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// Forward-only (D8, capture off under isolation): TLS is tunnelled with the
// target's own certificate and nothing is recorded; turning it off restores
// interception and recording.
func TestForwardOnly(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	plain := httptest.NewServer(h)
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(h)
	defer tlsSrv.Close()
	tr, _, _ := startProxy(t)
	var on atomic.Bool
	on.Store(true)
	tr.SetForwardOnly(on.Load)
	u, _ := url.Parse(tr.ProxyAddr())
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := c.Get(tlsSrv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, tlsSrv.Certificate().Raw) {
		t.Fatal("forward-only: the TLS connection was intercepted")
	}
	get(t, c, plain.URL+"/a")
	time.Sleep(200 * time.Millisecond)
	var n int
	if err := tr.db.QueryRow(`SELECT count(*) FROM exchanges`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("forward-only recorded %d exchanges (%v)", n, err)
	}
	on.Store(false)
	get(t, c, plain.URL+"/b")
	if got := waitScopes(t, tr, "exchanges", 1); len(got) != 1 {
		t.Fatalf("capture on: %d exchanges", len(got))
	}
}
