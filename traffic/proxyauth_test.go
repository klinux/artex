package traffic

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/egress"
)

func basic(user, pw string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pw))
}

func TestAuthorizeModes(t *testing.T) {
	const pw = "s3cret"
	cases := []struct {
		name   string
		mode   ProxyAuthMode
		remote string
		header string
		want   bool
	}{
		{"on/remote/no creds", ProxyAuthOn, "172.17.0.1:5555", "", false},
		{"on/remote/wrong", ProxyAuthOn, "203.0.113.9:5555", basic("artex", "nope"), false},
		{"on/remote/right", ProxyAuthOn, "203.0.113.9:5555", basic("artex", pw), true},
		{"on/remote/any user", ProxyAuthOn, "203.0.113.9:5555", basic(egress.PaceUser, pw), true},
		{"on/remote/bearer", ProxyAuthOn, "203.0.113.9:5555", "Bearer " + pw, false},
		{"on/remote/pace marker only", ProxyAuthOn, "203.0.113.9:5555", basic(egress.PaceUser, egress.PaceUser), false},
		{"on/loopback4", ProxyAuthOn, "127.0.0.1:5555", "", true},
		{"on/loopback6", ProxyAuthOn, "[::1]:5555", "", true},
		{"strict/loopback/no creds", ProxyAuthStrict, "127.0.0.1:5555", "", false},
		{"strict/loopback/right", ProxyAuthStrict, "127.0.0.1:5555", basic("x", pw), true},
		{"off/remote", ProxyAuthOff, "203.0.113.9:5555", "", true},
	}
	for _, c := range cases {
		tr := &Traffic{}
		tr.SetProxyAuth(ProxyAuth{Mode: c.mode, Password: pw})
		req := httptest.NewRequest(http.MethodConnect, "http://example.test:443", nil)
		req.RemoteAddr = c.remote
		if c.header != "" {
			req.Header.Set("Proxy-Authorization", c.header)
		}
		ok, err := tr.authorize(httptest.NewRecorder(), req)
		if ok != c.want {
			t.Errorf("%s: authorize = %v (%v), want %v", c.name, ok, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), pw) {
			t.Errorf("%s: error leaks the password: %v", c.name, err)
		}
	}
	// The zero value (no configuration) authorizes everyone, as before.
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.RemoteAddr = "203.0.113.9:1"
	if ok, _ := (&Traffic{}).authorize(nil, req); !ok {
		t.Error("zero-value Traffic must authorize")
	}
}

func TestProxyAddrCarriesCredential(t *testing.T) {
	tr := &Traffic{addr: ":8788"}
	tr.SetProxyAuth(ProxyAuth{Mode: ProxyAuthOn, Password: "pw"})
	if got, want := tr.ProxyAddr(), "http://artex:pw@127.0.0.1:8788"; got != want {
		t.Errorf("ProxyAddr = %q, want %q", got, want)
	}
	tr.SetProxyAuth(ProxyAuth{Mode: ProxyAuthOff, Password: "pw"})
	if got, want := tr.ProxyAddr(), "http://127.0.0.1:8788"; got != want {
		t.Errorf("ProxyAddr (off) = %q, want %q", got, want)
	}
	tr.SetProxyAuth(ProxyAuth{Mode: ProxyAuthStrict})
	u, err := url.Parse(tr.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	if pw, ok := u.User.Password(); !ok || len(pw) < 32 {
		t.Errorf("an empty password must be replaced by a random one, got %q", pw)
	}
}

func TestProxyAuthFromEnv(t *testing.T) {
	t.Setenv(ProxyAuthEnv, "")
	t.Setenv(ProxyPasswordEnv, "")
	a := ProxyAuthFromEnv()
	if a.Mode != ProxyAuthOn || len(a.Password) < 32 {
		t.Errorf("default = %v/%d chars, want on with a random password", a.Mode, len(a.Password))
	}
	if b := ProxyAuthFromEnv(); b.Password == a.Password {
		t.Error("random passwords repeat")
	}
	t.Setenv(ProxyPasswordEnv, " fixed ")
	t.Setenv(ProxyAuthEnv, "STRICT")
	if a := ProxyAuthFromEnv(); a.Mode != ProxyAuthStrict || a.Password != "fixed" {
		t.Errorf("strict/fixed = %v/%q", a.Mode, a.Password)
	}
	t.Setenv(ProxyAuthEnv, "off")
	if a := ProxyAuthFromEnv(); a.Mode != ProxyAuthOff {
		t.Errorf("off = %v", a.Mode)
	}
	t.Setenv(ProxyAuthEnv, "bogus")
	if a := ProxyAuthFromEnv(); a.Mode != ProxyAuthOn {
		t.Errorf("unrecognized value must fail closed to on, got %v", a.Mode)
	}
}

// Through a real proxy in strict mode: a client without the credential gets
// 407 on plain HTTP and on CONNECT; the URL ProxyAddr hands out (and its
// pace-marked form, as Bash gets it) works, and the credential does not reach
// the target.
func TestStrictProxyAuthEndToEnd(t *testing.T) {
	var leaked string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.Header.Get("Proxy-Authorization"); v != "" {
			leaked = v
		}
		_, _ = io.WriteString(w, "ok")
	})
	plainSrv := httptest.NewServer(handler)
	defer plainSrv.Close()
	tlsSrv := httptest.NewTLSServer(handler)
	defer tlsSrv.Close()
	tlsURL := strings.Replace(tlsSrv.URL, "127.0.0.1", "localhost", 1)

	tr, _, bare := startProxy(t)
	tr.SetProxyAuth(ProxyAuth{Mode: ProxyAuthStrict, Password: "correct-horse"})

	anon := proxyClient(t, tr, bare)
	resp, err := anon.Get(plainSrv.URL + "/x")
	if err != nil {
		t.Fatalf("anonymous plain GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("anonymous plain GET: %d, want 407", resp.StatusCode)
	}
	if resp.Header.Get("Proxy-Authenticate") == "" {
		t.Error("407 without Proxy-Authenticate: browsers will not prompt")
	}
	if _, err := anon.Get(tlsURL + "/x"); err == nil {
		t.Error("anonymous CONNECT succeeded, want 407")
	}
	wrong := proxyClient(t, tr, strings.Replace(bare, "http://", "http://artex:wrong@", 1))
	if resp, err := wrong.Get(plainSrv.URL + "/x"); err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("wrong password: %d, want 407", resp.StatusCode)
		}
	}

	for _, u := range []string{tr.ProxyAddr(), egress.MarkProxyURL(tr.ProxyAddr())} {
		c := proxyClient(t, tr, u)
		get(t, c, plainSrv.URL+"/plain")
		get(t, c, tlsURL+"/tls")
	}
	if leaked != "" {
		t.Errorf("Proxy-Authorization reached the target: %q", leaked)
	}
}
