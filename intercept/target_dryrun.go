package intercept

import (
	"context"
	"encoding/json"
)

// DryRun is what the target gate would decide for one connection of a scope
// (DryRunTarget).
type DryRun struct {
	// Allowed: the connection would be admitted.
	Allowed bool
	// Code is the platform code of a refusal (TARGET_RULE_BLOCKED,
	// TARGET_APPROVAL_PENDING, ...); empty when allowed.
	Code string
	// Cover says what admits it: "gate_off" (the scope's gate is off), "pin",
	// "name_only", "stored" (a stored exemption); "derived" when only a
	// derived exemption covers it, which task traffic does not get (D7).
	Cover  string
	Reason string
}

// DryRunTarget evaluates, without any side effect, what the gate of scope
// would decide for a connection to addr (host:port) made by an agent process
// of that scope through an ARTEX proxy (design 5.7, P2a audit mode). It runs
// the decision of a gated dial (asset block rules, exemptions, pins; DNS from
// the gate's cache) but writes no decided row, records no first use, raises
// no approval request and dials nothing.
//
// A derived exemption (the platform's own endpoints, D7) does not admit
// task-attributed proxy traffic: the result is a refusal with cover
// "derived". A scope whose gate is off admits everything (cover "gate_off"),
// as PinnedDialer does today.
func (i *Interceptor) DryRunTarget(ctx context.Context, scope TargetScope, toolName, addr string) DryRun {
	if scope.Enabled == nil || !scope.Enabled() {
		return DryRun{Allowed: true, Cover: "gate_off"}
	}
	if i == nil || i.targets == nil {
		return DryRun{Code: TargetGateUnavailable, Reason: "the scope's target gate is not available"}
	}
	t, err := parseTargetAddr(addr)
	if err != nil {
		return DryRun{Code: TargetGateUnavailable, Reason: "the address of the connection could not be read (" + err.Error() + ")"}
	}
	input, _ := json.Marshal(map[string]string{"dial": addr})
	ctx = WithCall(ctx, toolName, input)
	c := &targetCheck{i: i, ctx: ctx, scope: scope, tool: toolName, input: input, dry: true}
	unpinned, res := c.run([]Target{t})
	if res.Code != "" {
		return DryRun{Code: res.Code, Reason: res.Reason}
	}
	if len(unpinned) > 0 {
		return DryRun{Code: TargetApprovalPending, Reason: notCovered(unpinned[0], scope)}
	}
	cover := c.checked[0].cover
	if cover == coverDerived {
		return DryRun{Code: TargetApprovalPending, Cover: cover,
			Reason: t.String() + " is only covered by a derived exemption of the platform, which task traffic does not get (D7)"}
	}
	return DryRun{Allowed: true, Cover: cover}
}
