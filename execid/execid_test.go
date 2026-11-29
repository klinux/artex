package execid

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

func TestParseMode(t *testing.T) {
	for raw, want := range map[string]Mode{"": ModeOff, "off": ModeOff, " OFF ": ModeOff, "audit": ModeAudit, "Audit": ModeAudit, "on": ModeOn, "ON\n": ModeOn} {
		got, err := ParseMode(raw)
		if err != nil || got != want {
			t.Errorf("ParseMode(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"1", "true", "enforce", "of", "on,audit", "yes"} {
		if got, err := ParseMode(raw); err == nil {
			t.Errorf("ParseMode(%q) = %q, want an error", raw, got)
		}
	}
}

func perTask(v string) StoredLayout {
	return StoredLayout{Layout: string(LayoutPerTask), Set: true, Version: v, VersionSet: true}
}

var (
	noLayout     = StoredLayout{}
	sharedLayout = StoredLayout{Layout: string(LayoutShared), Set: true}
)

// TestPlanStartupTransitions covers each row of the transition table in design
// section 5.11.
func TestPlanStartupTransitions(t *testing.T) {
	full := func(m Mode, s StoredLayout) StartupInput {
		return StartupInput{Mode: m, Stored: s, ExecDropEnabled: true, MigrationAvailable: true, EnforcementAvailable: true}
	}
	p1a := func(m Mode, s StoredLayout) StartupInput {
		return StartupInput{Mode: m, Stored: s, ExecDropEnabled: true}
	}
	type want struct {
		layout     Layout
		migrate    bool
		deferred   bool
		identities bool
	}
	cases := []struct {
		name string
		in   StartupInput
		want want
	}{
		// shared/off: today's behaviour, whether or not the key exists.
		{"no setting + off", full(ModeOff, noLayout), want{LayoutShared, false, false, false}},
		{"shared + off", full(ModeOff, sharedLayout), want{LayoutShared, false, false, false}},
		{"shared + off (P1a build)", p1a(ModeOff, sharedLayout), want{LayoutShared, false, false, false}},
		// shared/off -> audit or on: one-time migration.
		{"shared -> audit migrates", full(ModeAudit, sharedLayout), want{LayoutPerTask, true, false, true}},
		{"no setting -> audit migrates", full(ModeAudit, noLayout), want{LayoutPerTask, true, false, true}},
		{"shared -> on migrates", full(ModeOn, sharedLayout), want{LayoutPerTask, true, false, true}},
		// The P1a build cannot migrate: identities only, layout stays shared.
		{"shared -> audit (P1a) defers", p1a(ModeAudit, sharedLayout), want{LayoutShared, false, true, true}},
		// per-task: off <-> audit <-> on changes enforcement only.
		{"per-task + off", full(ModeOff, perTask("1")), want{LayoutPerTask, false, false, true}},
		{"per-task + audit", full(ModeAudit, perTask("1")), want{LayoutPerTask, false, false, true}},
		{"per-task + on", full(ModeOn, perTask("1")), want{LayoutPerTask, false, false, true}},
		{"per-task + off (no migration code)", p1a(ModeOff, perTask("1")), want{LayoutPerTask, false, false, true}},
		{"per-task + audit (no migration code)", p1a(ModeAudit, perTask("1")), want{LayoutPerTask, false, false, true}},
		// per-task + off with the drop off: no identity exists to hand out.
		{"per-task + off, drop off", StartupInput{Mode: ModeOff, Stored: perTask("1")}, want{LayoutPerTask, false, false, false}},
	}
	for _, c := range cases {
		got, err := PlanStartup(c.in)
		if err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
			continue
		}
		g := want{got.Layout, got.Migrate, got.MigrationDeferred, got.Identities}
		if g != c.want || got.Mode != c.in.Mode {
			t.Errorf("%s: got %+v (mode %s), want %+v", c.name, g, got.Mode, c.want)
		}
	}

	refused := []struct {
		name, msg string
		in        StartupInput
	}{
		// per-task + older binary: unknown layout or newer version.
		{"unknown layout", "not a layout this binary knows", full(ModeOff, StoredLayout{Layout: "per-scope", Set: true})},
		{"newer layout version", "written by a newer ARTEX", full(ModeOff, perTask("2"))},
		{"newer layout version under on", "written by a newer ARTEX", full(ModeOn, perTask("7"))},
		{"per-task without version", "missing", full(ModeAudit, StoredLayout{Layout: string(LayoutPerTask), Set: true})},
		{"bad version", "not a valid layout version", full(ModeOff, perTask("x"))},
		{"zero version", "not a valid layout version", full(ModeOff, perTask("0"))},
		// on without its prerequisites (5.10), here: the P1a build.
		{"shared -> on (P1a)", "cannot enforce", p1a(ModeOn, sharedLayout)},
		{"per-task + on (P1a)", "cannot enforce", p1a(ModeOn, perTask("1"))},
		// audit/on without the privilege drop.
		{"audit without drop", "privilege drop", StartupInput{Mode: ModeAudit, Stored: sharedLayout, MigrationAvailable: true, EnforcementAvailable: true}},
		{"on without drop", "privilege drop", StartupInput{Mode: ModeOn, Stored: perTask("1"), MigrationAvailable: true, EnforcementAvailable: true}},
		{"unknown mode", "unknown isolation mode", StartupInput{Mode: "strict", ExecDropEnabled: true}},
	}
	for _, c := range refused {
		got, err := PlanStartup(c.in)
		if err == nil {
			t.Errorf("%s: want refusal, got %+v", c.name, got)
			continue
		}
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: error %q, want ErrRefused containing %q", c.name, err, c.msg)
		}
	}
}

// TestPlanStartupNeverReturnsShared checks that no flag value moves a per-task
// layout back to shared: that takes revert-layout.
func TestPlanStartupNeverReturnsShared(t *testing.T) {
	for _, m := range []Mode{ModeOff, ModeAudit, ModeOn} {
		got, err := PlanStartup(StartupInput{Mode: m, Stored: perTask("1"), ExecDropEnabled: true, MigrationAvailable: true, EnforcementAvailable: true})
		if err != nil || got.Layout != LayoutPerTask || got.Migrate {
			t.Errorf("per-task + %s: %+v, %v", m, got, err)
		}
	}
}

func TestCheckRevertLayout(t *testing.T) {
	if err := CheckRevertLayout(perTask("1"), ModeOff, 0); err != nil {
		t.Fatalf("per-task, off, idle: %v", err)
	}
	for name, c := range map[string]struct {
		s       StoredLayout
		m       Mode
		running int
		msg     string
	}{
		"audit":         {perTask("1"), ModeAudit, 0, "set it to off"},
		"on":            {perTask("1"), ModeOn, 0, "set it to off"},
		"running task":  {perTask("1"), ModeOff, 2, "2 task(s) are running"},
		"already share": {sharedLayout, ModeOff, 0, "already shared"},
		"no setting":    {noLayout, ModeOff, 0, "already shared"},
		"newer version": {perTask("3"), ModeOff, 0, "newer ARTEX"},
	} {
		err := CheckRevertLayout(c.s, c.m, c.running)
		if err == nil || !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: got %v, want refusal containing %q", name, err, c.msg)
		}
	}
}

func TestUIDRange(t *testing.T) {
	r, err := ParseUIDRange("")
	if err != nil || r != DefaultUIDRange() || r.Size() != 10000 {
		t.Fatalf("default: %v %v size %d", r, err, r.Size())
	}
	if err := r.Validate(10001, 10001); err != nil {
		t.Fatalf("default range invalid: %v", err)
	}
	if r, err = ParseUIDRange(" 30000 - 30009 "); err != nil || r != (UIDRange{30000, 30009}) || r.Size() != 10 {
		t.Fatalf("parse: %v %v", r, err)
	}
	if !r.Contains(30000) || !r.Contains(30009) || r.Contains(29999) || r.Contains(30010) {
		t.Fatal("Contains")
	}
	for _, raw := range []string{"20000", "a-b", "-5-10", "20000-", "20000-99999999999", "1-2-3"} {
		if r, err := ParseUIDRange(raw); err == nil {
			t.Errorf("ParseUIDRange(%q) = %v, want error", raw, r)
		}
	}
	for name, c := range map[string]struct {
		r   UIDRange
		res []uint32
		msg string
	}{
		"inverted":         {UIDRange{30000, 29999}, nil, "low is above high"},
		"reaches nobody":   {UIDRange{60000, 65534}, nil, "below 65534"},
		"reaches 65535":    {UIDRange{65535, 65535}, nil, "below 65534"},
		"beyond 16 bits":   {UIDRange{70000, 80000}, nil, "below 65534"},
		"root":             {UIDRange{0, 5000}, nil, "system accounts"},
		"system accounts":  {UIDRange{999, 5000}, nil, "system accounts"},
		"legacy executor":  {UIDRange{10000, 19999}, []uint32{10001, 10001}, "reserved id 10001"},
		"custom exec gid":  {UIDRange{20000, 29999}, []uint32{10001, 25000}, "reserved id 25000"},
		"exec uid at edge": {UIDRange{20000, 29999}, []uint32{29999}, "reserved id 29999"},
	} {
		if err := c.r.Validate(c.res...); err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: Validate = %v, want error containing %q", name, err, c.msg)
		}
	}
	if err := (UIDRange{1000, 1000}).Validate(); err != nil {
		t.Errorf("single id 1000: %v", err)
	}
	if err := (UIDRange{60000, 65533}).Validate(10001); err != nil {
		t.Errorf("top range: %v", err)
	}
	if id := IdentityFor(20005); id.UID != 20005 || id.GID != 20005 {
		t.Errorf("IdentityFor: %+v", id)
	}
}

func TestEpoch(t *testing.T) {
	e, err := CurrentEpoch()
	if runtime.GOOS != "linux" {
		if !errors.Is(err, ErrNoEpoch) {
			t.Fatalf("non-linux: %q %v", e, err)
		}
		return
	}
	if err != nil {
		t.Skipf("no /proc: %v", err)
	}
	again, err := CurrentEpoch()
	if err != nil || again != e || !strings.HasPrefix(string(e), "ipc") {
		t.Fatalf("epoch not stable: %q then %q (%v)", e, again, err)
	}
}

func TestNotCleanSweeper(t *testing.T) {
	var s Sweeper = NotCleanSweeper{}
	if clean, err := s.Sweep(t.Context(), []uint32{20000}); len(clean) != 0 || err != nil {
		t.Fatalf("NotCleanSweeper.Sweep = %v, %v", clean, err)
	}
}
