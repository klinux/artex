package traffic

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func insertScopedArchiveExchange(t *testing.T, tr *Traffic, id, host string, task, conv any) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,conversation_id)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "GET", "/", "https://"+host+"/", 200, "text/plain", 0, 0, "", task, conv); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, "GET / HTTP/1.1", []byte(nil), "HTTP/1.1 200 OK", []byte("ok")); err != nil {
		t.Fatal(err)
	}
}

func exchangeScope(t *testing.T, tr *Traffic, id string) (sql.NullInt64, sql.NullInt64) {
	t.Helper()
	var task, conv sql.NullInt64
	if err := tr.DB().QueryRow(`SELECT task_id, conversation_id FROM exchanges WHERE id=?`, id).Scan(&task, &conv); err != nil {
		t.Fatalf("scope of %s: %v", id, err)
	}
	return task, conv
}

func wantScope(t *testing.T, tr *Traffic, id string, task, conv int64) {
	t.Helper()
	gotTask, gotConv := exchangeScope(t, tr, id)
	if gotTask.Int64 != task || gotTask.Valid != (task > 0) || gotConv.Int64 != conv || gotConv.Valid != (conv > 0) {
		t.Fatalf("%s scope = task %v conv %v, want task %d conv %d", id, gotTask, gotConv, task, conv)
	}
}

// A v3 archive preserves each exchange's scope exactly: task-scoped,
// conversation-scoped and unscoped (NULL, not 0) rows round-trip unchanged.
func TestTrafficArchiveV3ScopeRoundTrip(t *testing.T) {
	const host = "scope-archive.example"
	src, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	insertScopedArchiveExchange(t, src, "ex-task", host, int64(41), nil)
	insertScopedArchiveExchange(t, src, "ex-conv", host, nil, int64(77))
	insertScopedArchiveExchange(t, src, "ex-none", host, nil, nil)

	dir := filepath.Join(t.TempDir(), "traffic")
	if n, err := src.ExportHosts([]string{host}, dir); err != nil || n != 3 {
		t.Fatalf("ExportHosts = (%d, %v), want 3", n, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snap ArchiveSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Version != 3 {
		t.Fatalf("archive version = %d, want 3", snap.Version)
	}

	dst, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if n, err := dst.ImportArchive(dir); err != nil || n != 3 {
		t.Fatalf("ImportArchive = (%d, %v), want 3", n, err)
	}
	wantScope(t, dst, "ex-task", 41, 0)
	wantScope(t, dst, "ex-conv", 0, 77)
	wantScope(t, dst, "ex-none", 0, 0)
}

// A v2 archive (written before scope existed) imports without error and with
// NULL scope, even if an entry carries scope fields.
func TestTrafficArchiveV2ImportsUnscoped(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "traffic")
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		t.Fatal(err)
	}
	v2JSON := `{
		"version": 2,
		"exchanges": [
			{"id": "v2-plain", "ts": 100, "host": "legacy.example", "method": "GET",
			 "url_template": "/a", "url": "https://legacy.example/a", "status": 200,
			 "content_type": "text/plain", "req_len": 0, "resp_len": 2,
			 "req_head": "GET /a HTTP/1.1", "resp_head": "HTTP/1.1 200 OK", "resp_body": "b2s="},
			{"id": "v2-smuggled", "ts": 101, "host": "legacy.example", "method": "GET",
			 "url_template": "/b", "url": "https://legacy.example/b", "status": 200,
			 "content_type": "text/plain", "req_len": 0, "resp_len": 2,
			 "req_head": "GET /b HTTP/1.1", "resp_head": "HTTP/1.1 200 OK", "resp_body": "b2s=",
			 "task_id": 5, "conversation_id": 6}
		],
		"blobs": []
	}`
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), []byte(v2JSON), 0o600); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if n, err := tr.ImportArchive(dir); err != nil || n != 2 {
		t.Fatalf("ImportArchive(v2) = (%d, %v), want (2, nil)", n, err)
	}
	wantScope(t, tr, "v2-plain", 0, 0)
	wantScope(t, tr, "v2-smuggled", 0, 0)
}

// The hot row wins on import, scope included: an existing row keeps its own
// scope (or lack of one) whatever the archived copy says.
func TestTrafficArchiveHotRowScopeWins(t *testing.T) {
	const host = "scope-hot.example"
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	insertScopedArchiveExchange(t, tr, "hot-task", host, int64(1), nil)
	insertScopedArchiveExchange(t, tr, "hot-conv", host, nil, int64(2))
	insertScopedArchiveExchange(t, tr, "hot-none", host, nil, nil)
	dir := filepath.Join(t.TempDir(), "traffic")
	if n, err := tr.ExportHosts([]string{host}, dir); err != nil || n != 3 {
		t.Fatalf("ExportHosts = (%d, %v), want 3", n, err)
	}
	// Change every live row's scope after the export.
	for _, q := range []string{
		`UPDATE exchanges SET task_id=NULL, conversation_id=9 WHERE id='hot-task'`,
		`UPDATE exchanges SET task_id=NULL, conversation_id=NULL WHERE id='hot-conv'`,
		`UPDATE exchanges SET task_id=8, conversation_id=NULL WHERE id='hot-none'`,
	} {
		if _, err := tr.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := tr.ImportArchive(dir); err != nil || n != 0 {
		t.Fatalf("ImportArchive over hot rows = (%d, %v), want (0, nil)", n, err)
	}
	wantScope(t, tr, "hot-task", 0, 9)
	wantScope(t, tr, "hot-conv", 0, 0)
	wantScope(t, tr, "hot-none", 8, 0)
}
