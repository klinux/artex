package traffic

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A store created before the scope columns gets them at the next open, keeps
// its rows (with NULL scope), and a second open changes nothing.
func TestScopeColumnsMigrateOldStore(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "_index"), 0o755); err != nil {
		t.Fatal(err)
	}
	old, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE exchanges (id TEXT PRIMARY KEY, ts INTEGER, host TEXT, method TEXT, url_template TEXT, url TEXT, status INTEGER, content_type TEXT, req_len INTEGER, resp_len INTEGER, path TEXT)`,
		`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES('old-1',1,'a.example','GET','/','http://a.example/',200,'',0,0,'')`,
		`CREATE TABLE raw_tcp_streams (id TEXT PRIMARY KEY, protocol TEXT NOT NULL DEFAULT 'tcp', host TEXT NOT NULL, port INTEGER NOT NULL, started_at INTEGER NOT NULL, ended_at INTEGER NOT NULL, duration_ms INTEGER NOT NULL, c2s_bytes INTEGER NOT NULL DEFAULT 0, s2c_bytes INTEGER NOT NULL DEFAULT 0, truncated INTEGER NOT NULL DEFAULT 0, c2s_preview BLOB, c2s_blob TEXT, s2c_preview BLOB, s2c_blob TEXT)`,
	} {
		if _, err := old.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	old.Close()

	for range 2 {
		tr, err := Open(dir, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		for _, table := range scopeTables {
			var n int
			if err := tr.db.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name IN ('task_id','conversation_id')`, table).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 2 {
				t.Fatalf("%s: %d scope columns", table, n)
			}
		}
		var task, conv sql.NullInt64
		if err := tr.db.QueryRow(`SELECT task_id, conversation_id FROM exchanges WHERE id='old-1'`).Scan(&task, &conv); err != nil {
			t.Fatal(err)
		}
		if task.Valid || conv.Valid {
			t.Fatalf("old row got a scope: %v %v", task, conv)
		}
		if plan := queryPlan(t, tr, `SELECT id FROM exchanges WHERE task_id=?`, 7); !strings.Contains(plan, "idx_exchanges_task_id") {
			t.Fatalf("task lookup does not use its index:\n%s", plan)
		}
		tr.Close()
	}
}

// Each capture path writes the scope it is given, and NULL for none.
func TestRecordWritesScope(t *testing.T) {
	tr, _ := openTraffic(t)
	scopeOf := func(table, id string) (task, conv sql.NullInt64) {
		t.Helper()
		if err := tr.db.QueryRow(`SELECT task_id, conversation_id FROM `+table+` WHERE id=?`, id).Scan(&task, &conv); err != nil {
			t.Fatal(table, id, err)
		}
		return task, conv
	}

	f := newFlow("a.example", "GET", "/x", nil, []byte("ok"))
	rq := flowRequestView(f.Request)
	rq.scope = db.TargetScopeRef{TaskID: 42}
	tr.recordViews(rq, flowResponseView(f.Response), nil)
	tr.record(newFlow("b.example", "GET", "/", nil, nil))
	rq = flowRequestView(f.Request)
	rq.scope = db.TargetScopeRef{ConversationID: 9}
	tr.recordViews(rq, flowResponseView(f.Response), nil)

	rows, err := tr.db.Query(`SELECT host, task_id, conversation_id FROM exchanges ORDER BY rowid`)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		host       string
		task, conv sql.NullInt64
	}
	var got []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.host, &r.task, &r.conv); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	rows.Close()
	if len(got) != 3 ||
		got[0].task.Int64 != 42 || got[0].conv.Valid ||
		got[1].task.Valid || got[1].conv.Valid ||
		got[2].task.Valid || got[2].conv.Int64 != 9 {
		t.Fatalf("exchange scopes: %+v", got)
	}

	now := time.Now()
	id, err := tr.RecordRawTCPStream(RawTCPCapture{Host: "c.example", Port: 22, StartedAt: now, EndedAt: now, Scope: db.TargetScopeRef{TaskID: 5}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if task, conv := scopeOf("raw_tcp_streams", id); task.Int64 != 5 || conv.Valid {
		t.Fatalf("raw tcp scope %v %v", task, conv)
	}
	id, err = tr.RecordRawUDPDatagram(RawUDPCapture{AssociationID: "a1", Host: "d.example", Port: 53, Direction: "c2s", Timestamp: now, Payload: []byte("q"), Scope: db.TargetScopeRef{ConversationID: 3}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if task, conv := scopeOf("raw_udp_datagrams", id); task.Valid || conv.Int64 != 3 {
		t.Fatalf("raw udp scope %v %v", task, conv)
	}
	id, err = tr.RecordRawUDPDatagram(RawUDPCapture{AssociationID: "a1", Host: "d.example", Port: 53, Direction: "c2s", Timestamp: now, Payload: []byte("q")}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if task, conv := scopeOf("raw_udp_datagrams", id); task.Valid || conv.Valid {
		t.Fatalf("unattributed raw udp scope %v %v", task, conv)
	}
}
