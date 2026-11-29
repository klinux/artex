package traffic

import (
	"context"
	"net"
	"reflect"
	"testing"
)

// What admitted a flow (P2c-2): the registry records the gate's AdmittedBy
// at the decision, Flows reports a copy, and a keep-alive re-admission that
// takes over an earlier handle's connections takes over its decisions too
// (distinct values only), so a revocation matching the decision a pooled
// upstream connection was dialled for still finds it.

// byGate admits every attributed connection, reporting by.
type byGate struct {
	by AdmittedBy
}

func (g byGate) Admit(_ context.Context, _ string, _ Attribution, dest string, _ bool) (Admission, error) {
	return Admission{Dest: dest, By: g.by, Dial: func(context.Context, string) (net.Conn, error) {
		a, b := net.Pipe()
		go b.Close()
		return a, nil
	}}, nil
}

func pinBy(id int64, version int, addrs ...string) AdmittedBy {
	return AdmittedBy{Cover: "pin", Host: "app.test", Port: 443, Addrs: addrs,
		PinID: id, PinVersion: version, PinHost: "app.test", PinPort: 443}
}

func TestFlowInfoAdmittedBy(t *testing.T) {
	tr := &Traffic{}
	by := pinBy(5, 2, "203.0.113.7")
	a, err := tr.admitConn(context.Background(), byGate{by}, ConnSOCKSTCP, taskAttr(7), true, "app.test:443", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	fs := tr.Flows(scope7)
	if len(fs) != 1 || !reflect.DeepEqual(fs[0].Admits, []AdmittedBy{by}) {
		t.Fatalf("flows %+v", fs)
	}
	// Flows hands out a copy.
	fs[0].Admits[0].Addrs[0] = "198.51.100.1"
	if got := tr.Flows(scope7)[0].Admits[0].Addrs[0]; got != "203.0.113.7" {
		t.Fatalf("the registry's entry changed through Flows: %s", got)
	}
	a.handle.release()

	// adopt: the reused connection's decision joins the new handle's.
	var r flowRegistry
	old := r.register(r.begin(scope7), ConnHTTP, "app.test:443", pinBy(5, 1, "203.0.113.7"), nil)
	up := &countCloser{}
	if err := old.attach(up); err != nil {
		t.Fatal(err)
	}
	h := r.register(r.begin(scope7), ConnHTTP, "app.test:443", AdmittedBy{Cover: "stored", Host: "app.test", Port: 443, Exemption: "app.test:443"}, nil)
	h.adopt(old)
	again := r.register(r.begin(scope7), ConnHTTP, "app.test:443", AdmittedBy{Cover: "stored", Host: "app.test", Port: 443, Exemption: "app.test:443"}, nil)
	again.adopt(h)
	fs = r.list(scope7)
	if len(fs) != 1 || len(fs[0].Admits) != 2 || fs[0].Admits[0].Cover != "stored" || fs[0].Admits[1].PinID != 5 {
		t.Fatalf("adopted decisions %+v", fs)
	}
	// A predicate on the earlier decision closes the pooled connection.
	if n := r.revokeWhere(scope7, func(fi FlowInfo) bool {
		for _, a := range fi.Admits {
			if a.PinID == 5 {
				return true
			}
		}
		return false
	}, "test"); n != 1 || up.n.Load() != 1 || r.count() != 0 {
		t.Fatalf("revoked %d, upstream closed %d, left %d", n, up.n.Load(), r.count())
	}
	// A revoked handle hands nothing over.
	gone := r.register(r.begin(scope7), ConnHTTP, "app.test:443", pinBy(6, 1), nil)
	r.revokeWhere(scope7, nil, "test")
	next := r.register(r.begin(scope7), ConnHTTP, "app.test:443", pinBy(7, 1), nil)
	next.adopt(gone)
	if fs := r.list(scope7); len(fs) != 1 || len(fs[0].Admits) != 1 || fs[0].Admits[0].PinID != 7 {
		t.Fatalf("after adopting a revoked handle %+v", fs)
	}
}

// A revocation across every scope matches in each of them and refuses the
// decisions of any scope in flight.
func TestFlowRegistryRevokeAll(t *testing.T) {
	var r flowRegistry
	ex := AdmittedBy{Cover: "stored", Exemption: "pypi.test:443"}
	c7, c8, keep := &countCloser{}, &countCloser{}, &countCloser{}
	r.register(r.begin(scope7), ConnSOCKSTCP, "pypi.test:443", ex, c7)
	r.register(r.begin(scope8), ConnSOCKSTCP, "pypi.test:443", ex, c8)
	kept := r.register(r.begin(scope8), ConnSOCKSTCP, "app.test:443", pinBy(1, 1), keep)
	inFlight := r.begin(scope7)
	n := r.revokeAll(func(fi FlowInfo) bool {
		return fi.AdmittedWhere(func(a AdmittedBy) bool { return a.Exemption == "pypi.test:443" })
	}, "test")
	if n != 2 || c7.n.Load() != 1 || c8.n.Load() != 1 || keep.n.Load() != 0 || !kept.live() || r.count() != 1 {
		t.Fatalf("revoked %d closes %d %d %d left %d", n, c7.n.Load(), c8.n.Load(), keep.n.Load(), r.count())
	}
	if h := r.register(inFlight, ConnHTTP, "x:80", AdmittedBy{}, nil); h.errFlow() == nil {
		t.Fatal("a decision in flight across a revocation of every scope is live")
	}
}
