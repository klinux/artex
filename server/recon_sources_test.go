package server

import (
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// The recon-source API (D6): behind the session, initially empty, exact host
// and port only, every change in the history with its approver.
func TestReconSourcesAPI(t *testing.T) {
	g := newGateServer(t)
	clear := func() {
		list, _ := g.m.pg.ListReconSources()
		for _, r := range list {
			_, _ = g.m.pg.RemoveReconSource(r.ID, "test")
		}
	}
	clear()
	t.Cleanup(clear)
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/target-gate/recon-sources"}, {"POST", "/api/target-gate/recon-sources"},
		{"DELETE", "/api/target-gate/recon-sources/1"}, {"GET", "/api/target-gate/recon-sources/history"},
	} {
		rec := httptest.NewRecorder()
		g.s.Handler().ServeHTTP(rec, httptest.NewRequest(c.method, c.path, strings.NewReader(`{}`)))
		if rec.Code != 401 {
			t.Fatalf("%s %s without a token: %d", c.method, c.path, rec.Code)
		}
	}
	if code, body := g.do(t, "GET", "/api/target-gate/recon-sources", ""); code != 200 || len(body["recon_sources"].([]any)) != 0 {
		t.Fatalf("initial: %d %v", code, body)
	}
	for name, entry := range map[string]string{
		"wildcard":   `{"host":"*.crt.sh","port":443}`,
		"suffix":     `{"host":".crt.sh","port":443}`,
		"range":      `{"host":"198.51.100.0/24","port":443}`,
		"all ports":  `{"host":"crt.sh","port":0}`,
		"no port":    `{"host":"crt.sh"}`,
		"url":        `{"host":"https://crt.sh/","port":443}`,
		"private ip": `{"host":"10.1.2.3","port":443}`,
		"loopback":   `{"host":"127.0.0.1","port":443}`,
		"metadata":   `{"host":"169.254.169.254","port":80}`,
		"single tld": `{"host":"localhost","port":443}`,
	} {
		if code, body := g.do(t, "POST", "/api/target-gate/recon-sources", entry); code != 400 {
			t.Errorf("%s: %d %v, want 400", name, code, body)
		}
	}
	code, body := g.do(t, "POST", "/api/target-gate/recon-sources", `{"host":"CRT.sh.","port":443,"note":"CT logs"}`)
	if code != 201 {
		t.Fatalf("add: %d %v", code, body)
	}
	src := body["recon_source"].(map[string]any)
	if src["host"] != "crt.sh" || src["port"].(float64) != 443 || src["added_by"] != "ARTEX" {
		t.Fatalf("added %v", src)
	}
	if code, _ := g.do(t, "POST", "/api/target-gate/recon-sources", `{"host":"crt.sh","port":443}`); code != 409 {
		t.Fatalf("duplicate: %d", code)
	}
	id := strconv.FormatInt(int64(src["id"].(float64)), 10)
	if code, _ := g.do(t, "DELETE", "/api/target-gate/recon-sources/999999", ""); code != 404 {
		t.Fatalf("delete unknown: %d", code)
	}
	if code, body := g.do(t, "DELETE", "/api/target-gate/recon-sources/"+id, ""); code != 200 {
		t.Fatalf("delete: %d %v", code, body)
	}
	code, body = g.do(t, "GET", "/api/target-gate/recon-sources/history", "")
	changes, _ := body["changes"].([]any)
	if code != 200 || len(changes) < 2 {
		t.Fatalf("history: %d %v", code, body)
	}
	last, prev := changes[0].(map[string]any), changes[1].(map[string]any)
	if last["action"] != "remove" || last["changed_by"] != "ARTEX" || last["before"] == nil || last["after"] != nil ||
		prev["action"] != "add" || prev["changed_by"] != "ARTEX" || prev["after"] == nil || prev["before"] != nil {
		t.Fatalf("history rows %v / %v", last, prev)
	}
}
