// Package execid holds the policy of per-task executor identities
// (docs/design/task-egress-isolation.md, sections 5.1 and 5.11): the isolation
// flag, the persisted run-directory layout and the rules for moving between
// them, the uid range, the container epoch, and the sweep interface that decides
// when a uid released in an earlier epoch may be handed out again.
//
// It has no database or server dependency; the db package stores the
// allocations and the server package wires the policy into task start-up.
package execid

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Mode is the value of ARTEX_TASK_ISOLATION: how much of the per-task isolation
// is enforced.
type Mode string

const (
	// ModeOff enforces nothing. With the shared layout this is the behaviour
	// before per-task identities existed.
	ModeOff Mode = "off"
	// ModeAudit gives every task its own identity and logs what enforcement
	// would block.
	ModeAudit Mode = "audit"
	// ModeOn gives every task its own identity and enforces the gate.
	ModeOn Mode = "on"
)

// EnvMode is the environment variable that selects the Mode.
const EnvMode = "ARTEX_TASK_ISOLATION"

// ParseMode reads the flag value. Empty means off (the default); any other
// value than off, audit or on is an error, so a typo cannot silently turn
// isolation off.
func ParseMode(raw string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(raw))) {
	case "", ModeOff:
		return ModeOff, nil
	case ModeAudit:
		return ModeAudit, nil
	case ModeOn:
		return ModeOn, nil
	}
	return "", fmt.Errorf("%s=%q: want off, audit or on", EnvMode, raw)
}

// Layout is the persisted setting exec_layout: who owns the run directories.
type Layout string

const (
	// LayoutShared is today's layout: every task's run directories belong to
	// the one executor gid (10001).
	LayoutShared Layout = "shared"
	// LayoutPerTask gives each task and conversation its own uid/gid and
	// directories owned by it (design section 5.3).
	LayoutPerTask Layout = "per-task"
)

// Settings keys of the persisted layout.
const (
	SettingLayout        = "exec_layout"
	SettingLayoutVersion = "exec_layout_version"
)

// KnownLayoutVersion is the newest per-task layout version this binary can run.
// A database that records a newer one was migrated by a newer binary, and this
// one refuses to start instead of guessing the ownership rules (design 5.11,
// "per-task + older binary").
const KnownLayoutVersion = 1

// StoredLayout is the layout as read from the settings table. Set is false
// when the key does not exist (an installation from before this setting).
type StoredLayout struct {
	Layout     string
	Set        bool
	Version    string
	VersionSet bool
}

// StartupInput is everything the start-up decision depends on.
type StartupInput struct {
	Mode   Mode
	Stored StoredLayout
	// ExecDropEnabled reports whether agent processes leave the server's
	// identity at all (server.ExecPrivilege.Enabled). Per-task identities are
	// meaningless without the drop.
	ExecDropEnabled bool
	// MigrationAvailable reports whether this build can perform the one-time
	// shared -> per-task layout migration (re-owning the run directories). It
	// is false until phase P1b; the layout then stays shared and the migration
	// is reported as deferred.
	MigrationAvailable bool
	// EnforcementAvailable reports whether this build can enforce isolation
	// (per-task spawning, proxy gating, firewall). Section 5.10: "on" refuses
	// to start when the prerequisites are missing. False until those phases
	// land.
	EnforcementAvailable bool
}

// StartupPlan is the outcome of PlanStartup.
type StartupPlan struct {
	Mode Mode
	// Layout is the layout the server runs with after start-up.
	Layout Layout
	// Migrate asks the caller to run the one-time shared -> per-task migration
	// and then persist Layout and KnownLayoutVersion.
	Migrate bool
	// MigrationDeferred reports that the flag asks for the per-task layout but
	// this build cannot migrate yet: identities are allocated and recorded, the
	// layout stays shared, nothing is re-owned.
	MigrationDeferred bool
	// Identities reports whether tasks and conversations get their own uid.
	Identities bool
}

// ErrRefused wraps every start-up refusal of PlanStartup.
var ErrRefused = errors.New("task isolation: start-up refused")

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, args...))
}

// parseStored validates the stored layout. A missing key is the shared layout.
// An unknown layout, or a version newer than this binary knows, is refused.
func parseStored(s StoredLayout) (Layout, error) {
	if !s.Set {
		return LayoutShared, nil
	}
	l := Layout(strings.TrimSpace(s.Layout))
	switch l {
	case LayoutShared:
		return l, nil
	case LayoutPerTask:
	default:
		return "", refuse("settings.%s=%q is not a layout this binary knows (shared, per-task); it was written by a newer ARTEX. Start that version, run `artex isolation revert-layout`, then downgrade", SettingLayout, s.Layout)
	}
	if !s.VersionSet {
		return "", refuse("settings.%s is per-task but %s is missing; the layout record is damaged", SettingLayout, SettingLayoutVersion)
	}
	v, err := strconv.Atoi(strings.TrimSpace(s.Version))
	if err != nil || v < 1 {
		return "", refuse("settings.%s=%q is not a valid layout version", SettingLayoutVersion, s.Version)
	}
	if v > KnownLayoutVersion {
		return "", refuse("the per-task layout version %d was written by a newer ARTEX (this binary knows up to %d). Start that version, run `artex isolation revert-layout`, then downgrade", v, KnownLayoutVersion)
	}
	return l, nil
}

// PlanStartup applies the transition table of design section 5.11 to the stored
// layout and the requested mode. It returns an error wrapping ErrRefused for
// every transition the table refuses; the server must not start then.
//
//	shared   + off          -> shared, nothing changes (today's behaviour)
//	shared   + audit | on   -> one-time migration to per-task (deferred while
//	                           the build cannot migrate)
//	per-task + off|audit|on -> per-task; only enforcement changes
//	per-task -> shared      -> never at start-up: `artex isolation revert-layout`
//	unknown layout / newer layout version -> refused (older binary)
func PlanStartup(in StartupInput) (StartupPlan, error) {
	switch in.Mode {
	case ModeOff, ModeAudit, ModeOn:
	default:
		return StartupPlan{}, refuse("unknown isolation mode %q", in.Mode)
	}
	layout, err := parseStored(in.Stored)
	if err != nil {
		return StartupPlan{}, err
	}
	if in.Mode != ModeOff && !in.ExecDropEnabled {
		return StartupPlan{}, refuse("%s=%s needs the executor privilege drop, which is off (the server is not root, the platform has no support, or -exec-uid is negative)", EnvMode, in.Mode)
	}
	if in.Mode == ModeOn && !in.EnforcementAvailable {
		return StartupPlan{}, refuse("%s=on: this build cannot enforce per-task isolation yet (no per-task process identity, proxy gate or firewall); use audit, which records identities without enforcing them", EnvMode)
	}
	plan := StartupPlan{Mode: in.Mode, Layout: layout}
	if layout == LayoutShared && in.Mode != ModeOff {
		if in.MigrationAvailable {
			plan.Migrate = true
			plan.Layout = LayoutPerTask
		} else {
			plan.MigrationDeferred = true
		}
	}
	// Without the privilege drop there is no executor identity to give out
	// (agents keep the server's identity, as today with -exec-uid=-1).
	plan.Identities = in.ExecDropEnabled && (plan.Layout == LayoutPerTask || in.Mode != ModeOff)
	return plan, nil
}

// CheckRevertLayout decides whether `artex isolation revert-layout` may run
// (design 5.11): only from the per-task layout, only with the flag off and only
// with no task running. The re-owning itself belongs to phase P1b.
func CheckRevertLayout(stored StoredLayout, mode Mode, runningTasks int) error {
	layout, err := parseStored(stored)
	if err != nil {
		return err
	}
	if layout != LayoutPerTask {
		return refuse("revert-layout: the layout is already %s", layout)
	}
	if mode != ModeOff {
		return refuse("revert-layout: %s is %s; set it to off first", EnvMode, mode)
	}
	if runningTasks > 0 {
		return refuse("revert-layout: %d task(s) are running; stop them first", runningTasks)
	}
	return nil
}
