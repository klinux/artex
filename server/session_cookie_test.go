package server

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func sessionCookieFrom(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	t.Fatalf("no %s cookie in response; Set-Cookie=%q", sessionCookie, w.Header().Values("Set-Cookie"))
	return nil
}

func TestLoginSetsHardenedSessionCookie(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-horse-1"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	getSetting := func(string) (string, bool, error) { return string(hash), true, nil }
	proxy := netip.MustParsePrefix("10.0.0.0/8")
	s := &Server{
		jwtKey:         []byte("0123456789abcdef0123456789abcdef"),
		loginLimit:     newLoginLimiter(time.Now),
		trustedProxies: []netip.Prefix{proxy},
	}
	for _, tc := range []struct {
		name       string
		tls        bool
		remote     string
		proto      string
		wantSecure bool
	}{
		{"plain http", false, "192.0.2.1:1234", "", false},
		{"direct TLS", true, "192.0.2.1:1234", "", true},
		{"https from trusted proxy", false, "10.1.2.3:1234", "https", true},
		{"https claimed by untrusted peer", false, "192.0.2.1:1234", "https", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
			r.RemoteAddr = tc.remote
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if tc.proto != "" {
				r.Header.Set("X-Forwarded-Proto", tc.proto)
			}
			w := httptest.NewRecorder()
			s.login(w, r, getSetting)
			if w.Code != 200 {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			c := sessionCookieFrom(t, w)
			if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
				t.Fatalf("cookie attributes: HttpOnly=%v SameSite=%v Path=%q", c.HttpOnly, c.SameSite, c.Path)
			}
			if c.Secure != tc.wantSecure {
				t.Fatalf("Secure=%v want %v", c.Secure, tc.wantSecure)
			}
			if c.MaxAge != int(jwtTTL/time.Second) {
				t.Fatalf("MaxAge=%d want %d", c.MaxAge, int(jwtTTL/time.Second))
			}
			if !s.sessionOK(c.Value) {
				t.Fatal("cookie value is not a valid session")
			}
			// Bearer clients keep getting the token in the body.
			var body struct {
				Token string `json:"token"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Token != c.Value {
				t.Fatalf("body token %q does not match cookie (err=%v)", body.Token, err)
			}
		})
	}
}

func TestJWTTTLIsShort(t *testing.T) {
	if jwtTTL > 24*time.Hour {
		t.Fatalf("jwtTTL=%v, want at most 24h", jwtTTL)
	}
}

// Logout needs no valid token: an expired or revoked cookie must still go.
func TestLogoutClearsCookieWithoutToken(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	h := s.requireAuth(http.HandlerFunc(s.authLogout))
	for _, cookie := range []string{"", "garbage"} {
		r := httptest.NewRequest("POST", "/api/auth/logout", nil)
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent {
			t.Fatalf("cookie %q: status=%d", cookie, w.Code)
		}
		c := sessionCookieFrom(t, w)
		if c.Value != "" || c.MaxAge >= 0 || !c.HttpOnly || c.Path != "/" {
			t.Fatalf("cookie %q: not cleared: %+v", cookie, c)
		}
	}
}

func TestInvalidCookieIsClearedOn401(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	h := s.requireAuth(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("reached handler") }))
	r := httptest.NewRequest("GET", "/api/tasks", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "garbage"})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("status=%d", w.Code)
	}
	if c := sessionCookieFrom(t, w); c.MaxAge >= 0 {
		t.Fatalf("invalid cookie not cleared: %+v", c)
	}
}

func TestAuthSessionReportsCookieState(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	ingest, err := signScopedJWT(s.jwtKey, 0, scopeIngest, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		cookie string
		want   bool
	}{
		{"valid session", tok, true},
		{"none", "", false},
		{"garbage", "garbage", false},
		{"ingest-scoped token", ingest, false},
	} {
		r := httptest.NewRequest("GET", "/api/auth/session", nil)
		if tc.cookie != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tc.cookie})
		}
		w := httptest.NewRecorder()
		s.requireAuth(http.HandlerFunc(s.authSession)).ServeHTTP(w, r)
		var body struct {
			Authenticated bool `json:"authenticated"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Authenticated != tc.want {
			t.Fatalf("%s: status=%d body=%s want authenticated=%v", tc.name, w.Code, w.Body.String(), tc.want)
		}
	}
}

// An ingest-scoped token reaches POST /api/traffic/ingest and nothing else,
// and it is never mistaken for a console session.
func TestIngestScopedTokenOnlyReachesIngest(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	session, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	// Mint through requireAuth with a real session.
	mint := s.requireAuth(http.HandlerFunc(s.mintIngestToken))
	w := httptest.NewRecorder()
	mint.ServeHTTP(w, requestWithToken("POST", "/api/traffic/ingest-token", session))
	if w.Code != 200 {
		t.Fatalf("mint status=%d body=%s", w.Code, w.Body.String())
	}
	var minted struct {
		Token string `json:"token"`
		Scope string `json:"scope"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &minted); err != nil || minted.Token == "" || minted.Scope != scopeIngest {
		t.Fatalf("mint body=%s", w.Body.String())
	}
	ingest := minted.Token
	if s.sessionOK(ingest) {
		t.Fatal("ingest token accepted as a session")
	}

	var reached string
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = r.Method + " " + r.URL.Path
		w.WriteHeader(204)
	}))
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"POST", "/api/traffic/ingest", 204},
		{"GET", "/api/traffic/ingest", 403},
		{"POST", "/api/traffic/ingest-token", 403},
		{"GET", "/api/tasks", 403},
		{"POST", "/api/tasks", 403},
		{"GET", "/api/traffic", 403},
		{"GET", "/api/logs/stream", 403},
		{"POST", "/api/traffic/ingest/", 403},
	} {
		reached = ""
		w := httptest.NewRecorder()
		h.ServeHTTP(w, requestWithToken(tc.method, tc.path, ingest))
		if w.Code != tc.want {
			t.Fatalf("%s %s: status=%d want %d", tc.method, tc.path, w.Code, tc.want)
		}
		if tc.want != 204 && reached != "" {
			t.Fatalf("%s %s: reached handler", tc.method, tc.path)
		}
	}

	// Handlers under the requireAuth exemption check sessionOK themselves.
	w = httptest.NewRecorder()
	s.health(w, requestWithToken("GET", "/api/health", ingest))
	if strings.Contains(w.Body.String(), "version") {
		t.Fatalf("health showed the version to an ingest token: %s", w.Body.String())
	}
	if s.approver(requestWithToken("POST", "/api/intercept/1/decide", ingest)) != "" {
		t.Fatal("ingest token recorded as an approver")
	}

	// A password change revokes the ingest token.
	s.applyPasswordVersion(5)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, requestWithToken("POST", "/api/traffic/ingest", ingest))
	if w.Code != 401 {
		t.Fatalf("ingest token after password change: status=%d want 401", w.Code)
	}
}

// `next dev` reads the live streams from :3000 straight off :8787 with the
// HttpOnly cookie, so a loopback cross-origin answer allows credentials; a
// same-origin or foreign one does not.
func TestCorsCredentialsOnlyForLoopbackDev(t *testing.T) {
	h := cors(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	for _, tc := range []struct {
		host, origin string
		want         string
	}{
		{"localhost:8787", "http://localhost:3000", "true"},
		{"127.0.0.1:8787", "http://127.0.0.1:3000", "true"},
		{"localhost:8787", "http://localhost:8787", ""},
		{"example.com", "http://localhost:3000", ""},
		{"localhost:8787", "https://evil.example", ""},
	} {
		r := httptest.NewRequest("GET", "/api/logs/stream", nil)
		r.Host = tc.host
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if got := w.Header().Get("Access-Control-Allow-Credentials"); got != tc.want {
			t.Fatalf("host %s origin %s: Allow-Credentials=%q want %q", tc.host, tc.origin, got, tc.want)
		}
	}
}
