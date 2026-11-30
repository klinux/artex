package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Task connections through the ARTEX proxies (design 5.7, phase P2b).
//
// A connection an agent process opens through the recording proxy, SOCKS5 or
// the transparent listener is attributed to its task or conversation by the
// kernel (the socket owner). AdmitTaskConnection takes the decision of the
// scope's target gate on it, with the rules that differ from the platform's
// own in-process clients (PinnedDialer):
//
//   - D7: a derived exemption (LLM gateways, the search backend, the platform
//     proxies) does not admit task traffic; the target goes through the pins
//     like any other.
//   - D6: a recon source (exact host and port, operator-approved, proxy only)
//     admits it, like a stored exemption: when every address it resolves to
//     is public.
//   - The connection goes to the addresses the decision compared and to
//     nothing else, also for a name-only pin: there is no second lookup
//     between the decision and the dial (DialAdmitted). Only when the proxy
//     forwards through the global egress proxy (ViaUpstream) does the upstream
//     proxy choose the address, and every pin is name-only, as for the
//     in-process clients behind a proxy.
//   - A scope whose gate is off still gets the asset block rules (global and
//     the task's), on the name and on the resolved addresses, as DialSOCKS5
//     does for unscoped connections.

// coverRecon: a recon source (D6) let the target pass.
const coverRecon = "recon"

// coverGateOff: the scope's gate is off; only the block rules applied.
const coverGateOff = "gate_off"

// TaskConnOptions are the circumstances of one task connection.
type TaskConnOptions struct {
	// ViaUpstream: the proxy reaches the target through the global egress
	// proxy, which resolves the name itself.
	ViaUpstream bool
}

// TaskAdmission is an admitted task connection.
type TaskAdmission struct {
	Host string
	Port int
	// Addrs are the addresses the decision compared, in order; the
	// connection is opened to them only (DialAdmitted).
	Addrs []string
	// Cover is what admitted it: pin, name_only, stored, recon or gate_off.
	Cover       string
	ViaUpstream bool

	// What admitted it, precisely (the connection registry matches a
	// revocation on it, design 5.7.1): the pin (cover pin or name_only: its
	// id, version and key; a pin's key is host and port, port 0 covering
	// every port), the stored exemption (cover stored: its TargetKey) or the
	// recon source (cover recon: its id).
	PinID      int64
	PinVersion int
	PinHost    string
	PinPort    int
	Exemption  string
	ReconID    int64
}

// Target is host:port of the admission.
func (a TaskAdmission) Target() string { return net.JoinHostPort(a.Host, strconv.Itoa(a.Port)) }

// reconStore is implemented by a target store that holds the recon sources.
type reconStore interface {
	// ReconSourceKeys returns the id of each entry by TargetKey.
	ReconSourceKeys() (map[string]int64, error)
}

// ReconSourceKeys implements reconStore for the database.
func (s dbTargetStore) ReconSourceKeys() (map[string]int64, error) {
	return s.d.ReconSourceKeys()
}

// AdmitTaskConnection decides one connection to addr (host:port) of an agent
// process of scope, made through an ARTEX proxy listener named by toolName
// (artex-proxy/connect, artex-proxy/socks-tcp, ...). It resolves the name once,
// afresh. A refusal is an error IsTargetBlocked recognises, with the platform
// code; a target no pin covers finds or opens the approval request (no wait)
// and is refused with TARGET_APPROVAL_PENDING.
func (i *Interceptor) AdmitTaskConnection(ctx context.Context, scope TargetScope, toolName, addr string, o TaskConnOptions) (TaskAdmission, error) {
	if i == nil || i.targets == nil {
		return TaskAdmission{}, &dialError{code: TargetGateUnavailable, target: addr, reason: "the target gate is not available"}
	}
	input, _ := json.Marshal(map[string]string{"dial": addr})
	ctx = WithCall(ctx, toolName, input)
	t, err := parseTargetAddr(addr)
	if err != nil {
		res := undeterminedTarget(ctx, scope, toolName, input, "the address of the connection could not be read ("+err.Error()+")")
		return TaskAdmission{}, &dialError{code: res.Code, target: addr, reason: res.Reason}
	}
	if scope.Enabled == nil || !scope.Enabled() {
		return i.admitGateOff(ctx, scope, toolName, t, o)
	}
	blocked := func(res TargetResult) error {
		return &dialError{code: res.Code, target: t.String(), reason: res.Reason}
	}
	var recon map[string]int64
	if rs, ok := i.targets.(reconStore); ok {
		if recon, err = rs.ReconSourceKeys(); err != nil {
			return TaskAdmission{}, blocked(TargetResult{Code: TargetGateUnavailable, Reason: "the recon sources could not be read: " + err.Error()})
		}
	}
	proxied := o.ViaUpstream
	c := &targetCheck{i: i, ctx: ctx, scope: scope, tool: toolName, input: input, fresh: true,
		noDerived: true, recon: recon, proxied: &proxied}
	unpinned, res := c.run([]Target{t})
	if res.Code != "" {
		return TaskAdmission{}, blocked(res)
	}
	if len(unpinned) > 0 {
		scope.WaitBound = 0
		if i.db == nil {
			// No store for approval requests: refused, nothing to wait for.
			return TaskAdmission{}, blocked(TargetResult{Code: TargetGateUnavailable, Reason: notCovered(unpinned[0], scope) + "; approval requests cannot be stored"})
		}
		res = i.RequestTargets(ctx, scope, toolName, input, unpinned, nil)
		if res.Code == "" {
			res.Code = TargetApprovalPending
		}
		if res.Code == TargetApprovalPending {
			res.Reason = notCovered(unpinned[0], scope)
		}
		return TaskAdmission{}, blocked(res)
	}
	ct := c.checked[0]
	if len(ct.ips) == 0 {
		return TaskAdmission{}, blocked(TargetResult{Code: TargetResolveFailed, Reason: "no address was resolved for " + t.String()})
	}
	a := TaskAdmission{Host: t.Host, Port: t.Port, Addrs: append([]string(nil), ct.ips...), Cover: ct.cover, ViaUpstream: o.ViaUpstream}
	switch {
	case ct.pin != nil:
		a.PinID, a.PinVersion, a.PinHost, a.PinPort = ct.pin.ID, ct.pin.Version, ct.pin.Host, ct.pin.Port
	case ct.cover == coverStored:
		a.Exemption = db.TargetKey(t.Host, t.Port)
	case ct.cover == coverRecon:
		a.ReconID = ct.reconID
	}
	return a, nil
}

// RecheckTaskAdmission decides again, without any side effect, whether
// admission a of an agent process of scope would still be admitted (design
// 5.7.1: a block rule or the scope's rules changed; the connection registry
// closes the flows that are no longer). It runs the decision of
// AdmitTaskConnection on the addresses a admitted (nothing is resolved: the
// flow is connected to those), and writes no decided row, records no first
// use, raises no approval request and dials nothing. nil: still admitted; a
// refusal carries the platform code (a target no pin covers any more is
// TARGET_APPROVAL_PENDING, without a request).
func (i *Interceptor) RecheckTaskAdmission(ctx context.Context, scope TargetScope, toolName string, a TaskAdmission) error {
	addr := a.Target()
	if i == nil || i.targets == nil {
		return &dialError{code: TargetGateUnavailable, target: addr, reason: "the target gate is not available"}
	}
	t, err := parseTargetAddr(addr)
	if err != nil {
		return &dialError{code: TargetGateUnavailable, target: addr, reason: "the address of the connection could not be read (" + err.Error() + ")"}
	}
	if len(a.Addrs) == 0 {
		return &dialError{code: TargetGateUnavailable, target: addr, reason: "the admission holds no address"}
	}
	if scope.Enabled == nil || !scope.Enabled() {
		ref, err := scope.ref()
		if err != nil {
			return &dialError{code: TargetGateUnavailable, target: addr, reason: err.Error()}
		}
		rules, err := i.targets.BlockRules(ref)
		if err != nil {
			return &dialError{code: TargetGateUnavailable, target: addr, reason: "the asset rules could not be read: " + err.Error()}
		}
		ct := &checkedTarget{Target: t, ips: a.Addrs}
		if rule, hit := blockRule(rules, ct); hit {
			return &dialError{code: TargetRuleBlocked, target: addr, reason: fmt.Sprintf("%s is blocked by an asset rule. %s", t, rule.Reason())}
		}
		return nil
	}
	var recon map[string]int64
	if rs, ok := i.targets.(reconStore); ok {
		if recon, err = rs.ReconSourceKeys(); err != nil {
			return &dialError{code: TargetGateUnavailable, target: addr, reason: "the recon sources could not be read: " + err.Error()}
		}
	}
	input, _ := json.Marshal(map[string]string{"dial": addr})
	ctx = WithCall(ctx, toolName, input)
	proxied := a.ViaUpstream
	c := &targetCheck{i: i, ctx: ctx, scope: scope, tool: toolName, input: input, fresh: true, dry: true,
		noDerived: true, recon: recon, proxied: &proxied, addrs: a.Addrs}
	unpinned, res := c.run([]Target{t})
	if res.Code != "" {
		return &dialError{code: res.Code, target: addr, reason: res.Reason}
	}
	if len(unpinned) > 0 {
		return &dialError{code: TargetApprovalPending, target: addr, reason: notCovered(unpinned[0], scope)}
	}
	return nil
}

// admitGateOff applies the asset block rules of the scope (global and the
// task's) to the name and to its fresh addresses.
func (i *Interceptor) admitGateOff(ctx context.Context, scope TargetScope, toolName string, t Target, o TaskConnOptions) (TaskAdmission, error) {
	ref, err := scope.ref()
	if err != nil {
		return TaskAdmission{}, &dialError{code: TargetGateUnavailable, target: t.String(), reason: err.Error()}
	}
	rules, err := i.targets.BlockRules(ref)
	if err != nil {
		return TaskAdmission{}, &dialError{code: TargetGateUnavailable, target: t.String(), reason: "the asset rules could not be read: " + err.Error()}
	}
	ct := &checkedTarget{Target: t}
	if t.Kind != TargetDomain {
		ct.ips, ct.resolver, ct.resolvedAt = []string{t.Host}, literalResolver, time.Now().UTC()
	}
	if rule, hit := blockRule(rules, ct); hit {
		return TaskAdmission{}, &dialError{code: TargetRuleBlocked, target: t.String(), reason: fmt.Sprintf("%s is blocked by an asset rule. %s", t, rule.Reason())}
	}
	if t.Kind == TargetDomain {
		c := &targetCheck{i: i, ctx: ctx, tool: toolName, fresh: true}
		c.resolve(ct, true)
		if ct.err != nil {
			return TaskAdmission{}, &dialError{code: TargetResolveFailed, target: t.String(), reason: fmt.Sprintf("the platform could not resolve %s (%v)", t.Host, ct.err)}
		}
		if rule, hit := blockRule(rules, ct); hit {
			return TaskAdmission{}, &dialError{code: TargetRuleBlocked, target: t.String(), reason: fmt.Sprintf("%s is blocked by an asset rule. %s", t, rule.Reason())}
		}
	}
	if len(ct.ips) == 0 {
		return TaskAdmission{}, &dialError{code: TargetResolveFailed, target: t.String(), reason: "no address was resolved for " + t.String()}
	}
	return TaskAdmission{Host: t.Host, Port: t.Port, Addrs: ct.ips, Cover: coverGateOff, ViaUpstream: o.ViaUpstream}, nil
}

// DialAdmitted connects to the addresses of an admission, in order, with the
// interceptor's base dialer: never to the name, so nothing is resolved again.
func (i *Interceptor) DialAdmitted(ctx context.Context, network string, a TaskAdmission) (net.Conn, error) {
	if len(a.Addrs) == 0 {
		return nil, &dialError{code: TargetGateUnavailable, target: a.Target(), reason: "the admission holds no address"}
	}
	if i == nil {
		var last error
		for _, ip := range a.Addrs {
			c, err := baseDial(ctx, network, net.JoinHostPort(ip, strconv.Itoa(a.Port)))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
	return i.dialAddrs(ctx, network, a.Addrs, a.Port)
}

// UDP4Addr is the first IPv4 address of an admission, for a UDP datagram.
func (a TaskAdmission) UDP4Addr() (*net.UDPAddr, error) {
	for _, raw := range a.Addrs {
		if ip, err := netip.ParseAddr(raw); err == nil && ip.Unmap().Is4() {
			return &net.UDPAddr{IP: net.IP(ip.Unmap().AsSlice()), Port: a.Port}, nil
		}
	}
	return nil, &net.AddrError{Err: "no IPv4 address found", Addr: strings.Join(a.Addrs, ", ")}
}

// RefusalCode returns the platform code of a refusal of AdmitTaskConnection
// or DialAdmitted, and its model-facing text.
func RefusalCode(err error) (code, text string) {
	if c, ok := IsTargetBlocked(err); ok {
		return c, err.Error()
	}
	return TargetGateUnavailable, err.Error()
}

// NewTargetRefusal builds a refusal error with a platform code, for a
// connection the proxies refuse before any gate decision (an unattributed
// owner, for example).
func NewTargetRefusal(code, target, reason string) error {
	return &dialError{code: code, target: target, reason: reason}
}

// ValidateReconSource checks an entry of the recon-source list (D6): an exact
// host (a name or an IP literal, no wildcard, suffix or range) and one port.
// It returns the normalised host.
func ValidateReconSource(host string, port int) (string, error) {
	raw := strings.TrimSpace(host)
	if raw == "" {
		return "", fmt.Errorf("the host is empty")
	}
	if strings.ContainsAny(raw, "*?/ \t") || strings.HasPrefix(raw, ".") || strings.Contains(raw, "://") {
		return "", fmt.Errorf("%q is not an exact host: no wildcard, suffix, range or URL", host)
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("the port must be 1-65535 (one exact port), got %d", port)
	}
	kind, h, ok := normalizeHost(raw, true)
	if !ok || kind == TargetCIDR {
		return "", fmt.Errorf("%q is not a host name or an IP address", host)
	}
	if kind == TargetDomain && !strings.Contains(h, ".") {
		return "", fmt.Errorf("%q is not a fully qualified name", host)
	}
	// The same hostname syntax as a persisted exemption: labels of 1-63
	// letters, digits, '-' or '_', not starting or ending with '-', 253 in
	// all (one trailing dot is dropped by the normalisation).
	if kind == TargetDomain && !validHostname(h) {
		return "", fmt.Errorf("%q is not a valid host name", host)
	}
	if kind == TargetIP {
		if a, err := netip.ParseAddr(h); err != nil || IsNonPublicAddr(a) {
			return "", fmt.Errorf("%s is not a public address; a recon source must be one", h)
		}
	}
	return h, nil
}
