package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// dialerTestAddon refuses CONNECTs to refused.test and rewrites the host of
// requests to rewrite.test (which makes them use a separate client).
type dialerTestAddon struct {
	BaseAddon
	target string
}

func (a *dialerTestAddon) Requestheaders(f *Flow) {
	if f.Request.Method == "CONNECT" && strings.HasPrefix(f.Request.URL.Host, "refused.test") {
		f.Response = &Response{StatusCode: 403, Body: []byte("refused")}
	}
}

func (a *dialerTestAddon) Request(f *Flow) {
	if f.Request.URL.Hostname() == "rewrite.test" {
		f.Request.URL.Host = a.target
	}
}

func TestUpstreamDialer(t *testing.T) {
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	handleError(t, err)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	target := ln.Addr().String()

	p, err := NewProxy(&Options{Addr: "127.0.0.1:0", SslInsecure: true})
	handleError(t, err)
	p.AddAddon(&dialerTestAddon{target: target})
	var mu sync.Mutex
	var dials []string
	clients := map[*ConnContext]bool{}
	// Every upstream proxy lookup can tell its client connection.
	var proxyLookups, proxyLookupsWithoutConn int
	p.SetUpstreamProxy(func(req *http.Request) (*url.URL, error) {
		mu.Lock()
		proxyLookups++
		if ConnContextOf(req.Context()) == nil {
			proxyLookupsWithoutConn++
		}
		mu.Unlock()
		return nil, nil
	})
	p.SetUpstreamDialer(func(ctx context.Context, connCtx *ConnContext, network, addr string) (net.Conn, error) {
		mu.Lock()
		dials = append(dials, addr)
		if connCtx != nil {
			clients[connCtx] = true
		}
		mu.Unlock()
		if strings.HasPrefix(addr, "blocked.test") {
			return nil, errors.New("blocked by the dialer")
		}
		return (&net.Dialer{}).DialContext(ctx, network, target)
	})
	pln, err := net.Listen("tcp", "127.0.0.1:0")
	handleError(t, err)
	p.entry.server.Addr = pln.Addr().String()
	go func() { _ = p.entry.server.Serve(&wrapListener{Listener: pln, proxy: p}) }()
	go func() { _ = p.attacker.start() }()
	defer p.Close()
	proxyURL, _ := url.Parse("http://" + pln.Addr().String())
	client := func() *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}}
	}
	get := func(c *http.Client, u string) (int, string) {
		t.Helper()
		res, err := c.Get(u)
		if err != nil {
			return 0, err.Error()
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}

	// Plain HTTP: the dialer opens the upstream connection.
	if code, body := get(client(), "http://plain.test/"); code != 200 || body != "ok" {
		t.Fatalf("plain: %d %q", code, body)
	}
	// The dialer can refuse.
	if code, _ := get(client(), "http://blocked.test/"); code != 502 {
		t.Fatalf("blocked plain: %d, want 502", code)
	}
	// A rewritten host uses a separate client, also dialed by the dialer;
	// two client connections never share it.
	c1, c2 := client(), client()
	if code, body := get(c1, "http://rewrite.test/"); code != 200 || body != "ok" {
		t.Fatalf("rewrite: %d %q", code, body)
	}
	if code, body := get(c2, "http://rewrite.test/"); code != 200 || body != "ok" {
		t.Fatalf("rewrite 2: %d %q", code, body)
	}
	// An addon can answer a CONNECT itself.
	res, err := client().Get("https://refused.test/")
	if err == nil {
		res.Body.Close()
		t.Fatal("refused CONNECT: no error")
	}
	if !strings.Contains(err.Error(), "Forbidden") && !strings.Contains(err.Error(), "403") {
		t.Fatalf("refused CONNECT: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(dials, ",")
	for _, want := range []string{"plain.test:80", "blocked.test:80", target} {
		if !strings.Contains(joined, want) {
			t.Errorf("dials %q: missing %s", joined, want)
		}
	}
	if strings.Contains(joined, "refused.test") {
		t.Errorf("a refused CONNECT was dialed: %q", joined)
	}
	if strings.Count(joined, target) < 2 {
		t.Errorf("the rewritten requests of two client connections shared a connection: %q", joined)
	}
	if proxyLookups == 0 || proxyLookupsWithoutConn != 0 {
		t.Errorf("upstream proxy lookups: %d, %d without a client connection", proxyLookups, proxyLookupsWithoutConn)
	}
	if len(clients) < 4 {
		t.Errorf("the dialer saw %d client connections, want >= 4", len(clients))
	}
}
