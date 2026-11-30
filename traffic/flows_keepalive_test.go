package traffic

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"
)

// Keep-alive reuse (P2c-2): a plain-HTTP keep-alive connection reuses the
// upstream connection dialled for an earlier request's decision. A
// fine-grained trigger that revokes only that earlier decision (here: a pin)
// still closes the pooled upstream connection and the client connection,
// and refuses the later request still trickling its body on it, although
// the later request was admitted by something else; another client
// connection admitted only by the other decision keeps working.

// provGate is a fakeGate whose admissions report by (changed by the test).
type provGate struct {
	*fakeGate
	mu sync.Mutex
	by AdmittedBy
}

func (g *provGate) set(by AdmittedBy) {
	g.mu.Lock()
	g.by = by
	g.mu.Unlock()
}

func (g *provGate) Admit(ctx context.Context, kind string, attr Attribution, dest string, via bool) (Admission, error) {
	a, err := g.fakeGate.Admit(ctx, kind, attr, dest, via)
	g.mu.Lock()
	a.By = g.by
	g.mu.Unlock()
	return a, err
}

func TestFlowsKeepAliveReuseRevokedByEarlierDecision(t *testing.T) {
	tr, _, fg := gatedProxy(t, taskAttr(7))
	g := &provGate{fakeGate: fg}
	tr.SetGate(g)
	app := newCountingServer(t, "app", false)
	g.permit("app.test:80", app.addr())
	pin := AdmittedBy{Cover: "pin", Host: "app.test", Port: 80, Addrs: []string{"203.0.113.7"}, PinID: 1, PinVersion: 1, PinHost: "app.test", PinPort: 80}
	stored := AdmittedBy{Cover: "stored", Host: "app.test", Port: 80, Addrs: []string{"203.0.113.7"}, Exemption: "app.test:80"}

	// Request 1, admitted by the pin, dials the upstream connection.
	g.set(pin)
	c1, br1 := dialProxy(t, tr)
	if code, _, _, err := rawGet(c1, br1, "http://app.test/", "app.test"); err != nil || code != 200 {
		t.Fatalf("request 1: %d %v", code, err)
	}
	// Request 2, admitted by the exemption, reuses it.
	g.set(stored)
	if code, _, _, err := rawGet(c1, br1, "http://app.test/", "app.test"); err != nil || code != 200 {
		t.Fatalf("request 2: %d %v", code, err)
	}
	if _, dials := g.snapshot(); len(dials) != 1 {
		t.Fatalf("the keep-alive request was not on the pooled connection: dials %v", dials)
	}
	fs := tr.Flows(scope7)
	if len(fs) != 1 || len(fs[0].Admits) != 2 {
		t.Fatalf("the reusing flow does not hold both decisions: %+v", fs)
	}
	// Another client connection, admitted only by the exemption.
	c2, br2 := dialProxy(t, tr)
	if code, _, _, err := rawGet(c2, br2, "http://app.test/", "app.test"); err != nil || code != 200 {
		t.Fatalf("other connection: %d %v", code, err)
	}
	// Request 3 on the pooled connection, admitted by the exemption, its
	// body still coming.
	calls, _ := g.snapshot()
	fmt.Fprintf(c1, "POST http://app.test/ HTTP/1.1\r\nHost: app.test\r\nContent-Length: 10\r\n\r\nhello")
	waitUntil(t, "the decision of request 3", func() bool { c, _ := g.snapshot(); return len(c) == len(calls)+1 })
	dialCount := func() int { _, d := g.snapshot(); return len(d) }
	hits, dialsBefore := app.hits.Load(), dialCount()

	n := tr.RevokeWhere(scope7, func(fi FlowInfo) bool {
		return fi.AdmittedWhere(func(a AdmittedBy) bool { return a.PinID == 1 })
	}, "pin revoked")
	if n != 1 {
		t.Fatalf("revoked %d, want the pooled connection's flow only", n)
	}
	_, _ = io.WriteString(c1, "world")
	_ = c1.SetReadDeadline(time.Now().Add(3 * time.Second))
	if resp, err := http.ReadResponse(br1, nil); err == nil && resp.StatusCode == 200 {
		t.Fatal("request 3 went through on the upstream connection of the revoked decision")
	}
	if app.hits.Load() != hits || dialCount() != dialsBefore {
		t.Fatal("request 3 reached the target after the revocation")
	}
	if code, _, _, err := rawGet(c2, br2, "http://app.test/", "app.test"); err != nil || code != 200 {
		t.Fatalf("the other connection after the revocation: %d %v", code, err)
	}
	c2.Close()
	waitNoFlows(t, tr)
}
