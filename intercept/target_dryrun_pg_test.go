package intercept

import (
	"testing"
	"time"
)

// The dry run of a connection decides like the gate of a dial, and leaves no
// trace: no request, no decided row, no first use recorded.
func TestDryRunTargetHasNoSideEffects(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	res.set("app.example.com", "203.0.113.7")
	res.set("other.example.com", "203.0.113.8")
	res.set("llm.example.net", "198.51.100.5")
	ic.SetDerivedExemptions(func() []string { return []string{"https://llm.example.net"} })
	scope := taskScope(t, d, ic, time.Minute)

	got := ic.DryRunTarget(t.Context(), scope, "audit", "other.example.com:443")
	if got.Allowed || got.Code != TargetApprovalPending {
		t.Fatalf("unpinned: %+v", got)
	}
	if rows := openRows(t, d, scope); len(rows) != 0 {
		t.Fatalf("the dry run opened requests %v", rows)
	}
	if rows := decidedRows(t, d, scope); len(rows) != 0 {
		t.Fatalf("the dry run wrote %d decided rows", len(rows))
	}

	pinURL(t, d, ic, scope, "https://app.example.com/")
	before := len(decidedRows(t, d, scope))
	got = ic.DryRunTarget(t.Context(), scope, "audit", "app.example.com:443")
	if !got.Allowed || got.Code != "" || (got.Cover != coverPin && got.Cover != coverNameOnly) {
		t.Fatalf("pinned: %+v", got)
	}
	if n := len(decidedRows(t, d, scope)); n != before {
		t.Fatalf("the dry run wrote a first-use row (%d -> %d)", before, n)
	}
	// The first real use is still logged: the dry run did not consume it.
	mustPass(t, "the real check", ic, scope, "https://app.example.com/")
	if n := len(decidedRows(t, d, scope)); n != before+1 {
		t.Fatalf("the real first use: %d -> %d rows, want one more", before, n)
	}

	// D7: a derived exemption does not admit task traffic.
	got = ic.DryRunTarget(t.Context(), scope, "audit", "llm.example.net:443")
	if got.Allowed || got.Cover != coverDerived || got.Code != TargetApprovalPending {
		t.Fatalf("derived exemption: %+v", got)
	}

	if got = ic.DryRunTarget(t.Context(), scope, "audit", "not an address"); got.Allowed || got.Code != TargetGateUnavailable {
		t.Fatalf("bad address: %+v", got)
	}
	off := scope
	off.Enabled = func() bool { return false }
	if got = ic.DryRunTarget(t.Context(), off, "audit", "other.example.com:443"); !got.Allowed || got.Cover != "gate_off" {
		t.Fatalf("gate off: %+v", got)
	}
	if rows := openRows(t, d, scope); len(rows) != 0 {
		t.Fatalf("requests opened: %v", rows)
	}
}
