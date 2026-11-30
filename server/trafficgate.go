package server

import (
	"context"
	"fmt"
	"net"
	"strconv"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

// Per-task gating of the agent-facing listeners (design 5.7, phase P2b): the
// server's traffic.Gate. Only a connection attributed to a task or
// conversation this server holds passes, and only as that scope's target
// gate admits it (intercept.AdmitTaskConnection: D7 no derived exemptions,
// D6 recon sources, the exact approved addresses). Every other owner (the
// untasked executor, an unattributed or unknown uid) is refused: fail closed
// (design 5.7: "policed uid without scope or unknown uid -> refuse"). The
// server's own connections (uid 0) never reach the gate.
//
// It is installed only when isolation enforces (ARTEX_TASK_ISOLATION=on),
// which the start-up still refuses (isolationEnforcementAvailable) until the
// connection registry (P2c, closing on every trigger of 5.7.1) and the
// firewall (P3) exist; tests install it directly.
type taskGate struct {
	scope func(pgdb.TargetScopeRef) (intercept.TargetScope, bool)
	ic    *intercept.Interceptor
}

// Admit implements traffic.Gate.
func (g *taskGate) Admit(ctx context.Context, kind string, attr traffic.Attribution, dest string, viaUpstream bool) (traffic.Admission, error) {
	if !attr.Attributed() {
		why := fmt.Sprintf("the connection's owner is %s", attr.Class)
		if attr.Class != traffic.OwnerUnknown {
			why += fmt.Sprintf(" (uid %d)", attr.UID)
		}
		if attr.Reason != "" {
			why += ": " + attr.Reason
		}
		return traffic.Admission{}, intercept.NewTargetRefusal(intercept.TargetGateUnavailable, dest,
			why+"; only processes of a task or conversation with an active identity may use the ARTEX proxies")
	}
	scope, ok := g.scope(attr.Scope)
	if !ok {
		return traffic.Admission{}, intercept.NewTargetRefusal(intercept.TargetGateUnavailable, dest,
			scopeLabel(attr.Scope)+" is not live on this server")
	}
	a, err := g.ic.AdmitTaskConnection(ctx, scope, "artex-proxy/"+kind, dest, intercept.TaskConnOptions{ViaUpstream: viaUpstream})
	if err != nil {
		return traffic.Admission{}, err
	}
	ic := g.ic
	return traffic.Admission{
		Dest: a.Target(),
		Dial: func(ctx context.Context, network string) (net.Conn, error) { return ic.DialAdmitted(ctx, network, a) },
		UDP4: a.UDP4Addr,
		By:   admittedBy(a),
	}, nil
}

// Recheck implements traffic.Rechecker: decision a of scope decided again,
// without side effects, under the current policy (design 5.7.1: a block
// rule or the scope's target gate changed). A scope not live here is
// refused.
func (g *taskGate) Recheck(ctx context.Context, ref pgdb.TargetScopeRef, a traffic.AdmittedBy) error {
	dest := net.JoinHostPort(a.Host, strconv.Itoa(a.Port))
	scope, ok := g.scope(ref)
	if !ok {
		return intercept.NewTargetRefusal(intercept.TargetGateUnavailable, dest, scopeLabel(ref)+" is not live on this server")
	}
	return g.ic.RecheckTaskAdmission(ctx, scope, "artex-proxy/recheck", intercept.TaskAdmission{
		Host: a.Host, Port: a.Port, Addrs: a.Addrs, Cover: a.Cover, ViaUpstream: a.ViaUpstream,
	})
}

// admittedBy is what the connection registry records of an admission.
func admittedBy(a intercept.TaskAdmission) traffic.AdmittedBy {
	return traffic.AdmittedBy{
		Cover: a.Cover, Host: a.Host, Port: a.Port, Addrs: append([]string(nil), a.Addrs...), ViaUpstream: a.ViaUpstream,
		PinID: a.PinID, PinVersion: a.PinVersion, PinHost: a.PinHost, PinPort: a.PinPort,
		Exemption: a.Exemption, ReconID: a.ReconID,
	}
}

// revokeScopeFlows closes every flow the recording proxy, SOCKS5 and the
// transparent listener admitted for scope, open or not dialled yet (design
// 5.7.1, traffic.RevokeScope). Coarse triggers of P2c-1: the task paused or
// terminal, deleted or archived, the conversation deleted, the uid release
// (at the draining step, before the reap).
func (m *Manager) revokeScopeFlows(scope pgdb.TargetScopeRef, why string) {
	if m == nil || m.traffic == nil {
		return
	}
	m.traffic.RevokeScope(scope, why)
}

// Fine-grained triggers (design 5.7.1, P2c-2). Each runs after the change
// is stored, so a decision taken from then on sees it; traffic.RevokeWhere
// also refuses the decisions of the scope in flight. The predicates read
// only the registry's FlowInfo (they run under the registry lock).

// revokePinFlows closes the flows of scope admitted by pin, which the
// operator revoked: by pin's key, at pin's version or an earlier one (the
// versions it superseded; a later version of the key is another pin).
func (m *Manager) revokePinFlows(scope pgdb.TargetScopeRef, pin *pgdb.TargetPin) {
	if m == nil || pin == nil {
		return
	}
	// The direct sets first (design 5.7.1 ordering), then the registry.
	m.firewallRefresh(scope, fmt.Sprintf("pin v%d of %s revoked", pin.Version, pgdb.TargetKey(pin.Host, pin.Port)))
	if m.traffic == nil {
		return
	}
	m.traffic.RevokeWhere(scope, func(fi traffic.FlowInfo) bool {
		return fi.AdmittedWhere(func(a traffic.AdmittedBy) bool { return admittedByPin(a, pin) })
	}, fmt.Sprintf("pin v%d of %s revoked", pin.Version, pgdb.TargetKey(pin.Host, pin.Port)))
}

// pinChangedFlows is the interceptor's pin observer: a human approval wrote
// pin, a new version of its key when an active pin existed. The flows of
// its scope admitted by an earlier version of the key to an address the new
// version does not hold are closed. (Today an approval only adds addresses
// to the key, so this closes nothing unless the set shrinks; it keeps the
// registry right if it ever does.) A name-only pin compares no address.
func (m *Manager) pinChangedFlows(pin *pgdb.TargetPin) {
	if m == nil || pin == nil {
		return
	}
	scope := pgdb.TargetScopeRef{}
	switch {
	case pin.TaskID != nil:
		scope.TaskID = *pin.TaskID
	case pin.ConversationID != nil:
		scope.ConversationID = *pin.ConversationID
	default:
		return
	}
	// The approved addresses reach the scope's direct sets (D3: name-only
	// pins add nothing), before the registry closes what the new version
	// lacks.
	m.firewallRefresh(scope, fmt.Sprintf("pin %s v%d approved", pgdb.TargetKey(pin.Host, pin.Port), pin.Version))
	if m.traffic == nil || pin.NameOnlyEffective {
		return
	}
	held := map[string]bool{}
	for _, ip := range pin.PinnedIPs {
		held[ip] = true
	}
	m.traffic.RevokeWhere(scope, func(fi traffic.FlowInfo) bool {
		return fi.AdmittedWhere(func(a traffic.AdmittedBy) bool {
			if a.Cover != "pin" || a.PinID == 0 || a.PinHost != pin.Host || a.PinPort != pin.Port || a.PinVersion >= pin.Version {
				return false
			}
			for _, ip := range a.Addrs {
				if !held[ip] {
					return true
				}
			}
			return false
		})
	}, fmt.Sprintf("pin %s superseded by v%d without an admitted address", pgdb.TargetKey(pin.Host, pin.Port), pin.Version))
}

// exemptionsChangedFlows closes the flows of every scope a stored exemption
// admitted that the stored list no longer holds (the list is read after the
// change: a concurrent change can only close more).
func (m *Manager) exemptionsChangedFlows() {
	if m == nil || m.traffic == nil || m.interceptor == nil {
		return
	}
	held := map[string]bool{}
	list, _, err := m.interceptor.Exemptions()
	if err == nil {
		for _, e := range list {
			held[pgdb.TargetKey(e.Host, e.Port)] = true
		}
	} // unreadable: every flow an exemption admitted is closed (fail closed)
	m.traffic.RevokeAllWhere(func(fi traffic.FlowInfo) bool {
		return fi.AdmittedWhere(func(a traffic.AdmittedBy) bool { return a.Cover == "stored" && !held[a.Exemption] })
	}, "stored exemption removed")
}

// reconRemovedFlows closes the flows of every scope recon source src
// admitted (D6; its id names one entry for good).
func (m *Manager) reconRemovedFlows(src pgdb.ReconSource) {
	if m == nil || m.traffic == nil {
		return
	}
	m.traffic.RevokeAllWhere(func(fi traffic.FlowInfo) bool {
		return fi.AdmittedWhere(func(a traffic.AdmittedBy) bool { return a.Cover == "recon" && a.ReconID == src.ID })
	}, "recon source "+pgdb.TargetKey(src.Host, src.Port)+" removed")
}

// recheckScopeFlows re-checks the flows of scope with the gate and closes
// those it no longer admits: a rule of the scope changed or its target gate
// was turned on.
func (m *Manager) recheckScopeFlows(scope pgdb.TargetScopeRef, why string) {
	if m == nil {
		return
	}
	m.firewallRefresh(scope, why) // a block rule may drop pinned addresses
	if m.traffic == nil {
		return
	}
	m.traffic.RecheckScope(scope, why)
}

// recheckAllFlows re-checks the flows of every scope: a global asset block
// rule changed.
func (m *Manager) recheckAllFlows(why string) {
	if m == nil {
		return
	}
	m.firewallRefreshAll(why)
	if m.traffic == nil {
		return
	}
	m.traffic.RecheckAll(why)
}

// admittedByPin: a was admitted by pin or by a version of its key that pin
// superseded.
func admittedByPin(a traffic.AdmittedBy, pin *pgdb.TargetPin) bool {
	return a.PinID != 0 && a.PinHost == pin.Host && a.PinPort == pin.Port && a.PinVersion <= pin.Version
}
