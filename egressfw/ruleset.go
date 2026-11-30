package egressfw

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Proto is the transport protocol of an Allow entry.
type Proto uint8

const (
	// ProtoAny matches every protocol. With Port 0 the entry allows the whole
	// address (TCP, UDP, ICMP, ...); with a port it stands for TCP and UDP.
	ProtoAny Proto = iota
	// ProtoTCP is TCP only.
	ProtoTCP
	// ProtoUDP is UDP only.
	ProtoUDP
)

func (p Proto) String() string {
	switch p {
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	}
	return "any"
}

// UIDRange is an inclusive range of socket owner uids under the policy.
type UIDRange struct{ First, Last uint32 }

func (r UIDRange) contains(uid uint32) bool { return uid >= r.First && uid <= r.Last }

func (r UIDRange) nft() string {
	if r.First == r.Last {
		return fmt.Sprint(r.First)
	}
	return fmt.Sprintf("%d-%d", r.First, r.Last)
}

// Allow is one destination a task may connect to directly.
type Allow struct {
	// Prefix is an address (a /32 or /128) or a network (a CIDR pin).
	Prefix netip.Prefix
	// Proto and Port narrow the entry. Port 0 means every port and requires
	// ProtoAny (a target pin on port 0 covers the whole host).
	Proto Proto
	Port  uint16
}

// Relay is one SOCKS5 UDP relay socket and the uid allowed to send to it.
type Relay struct {
	// Addr is the relay's loopback address and port.
	Addr netip.AddrPort
	// UID owns the association (its control connection's socket).
	UID uint32
}

// Task is the direct-egress allow list of one task executor uid.
type Task struct {
	UID   uint32
	Allow []Allow
}

// dnsRedirectPrio is the priority of the dns_redirect chain: dstnat - 1, so
// it runs before Docker's output NAT for 127.0.0.11.
const dnsRedirectPrio = -101

// DNSMode selects how policed uids reach DNS.
type DNSMode int

const (
	// DNSResolvers accepts TCP and UDP to the listed resolvers, matched on the
	// destination before any NAT (so Docker's 127.0.0.11, which Docker
	// translates to a random port, matches on 127.0.0.11:53).
	DNSResolvers DNSMode = iota
	// DNSRedirect translates every port-53 packet of a policed uid to the
	// ARTEX DNS stub, whatever resolver the tool chose (nuclei, httpx and
	// bbot carry their own resolver lists). The stub is accepted as a local
	// listener. Without the NAT chain the packet would reach the filter with
	// its original destination and be rejected: the mode fails closed.
	DNSRedirect
)

// DNS is the DNS policy.
type DNS struct {
	Mode DNSMode
	// Resolvers is used by DNSResolvers.
	Resolvers []netip.AddrPort
	// Stub4 (required) and Stub6 (optional) are the loopback addresses of the
	// DNS stub for DNSRedirect.
	Stub4 netip.AddrPort
	Stub6 netip.AddrPort
	// Rate and Burst cap, per policed uid, the packets that reach the stub
	// in DNSRedirect (a dynamic set keyed by meta skuid, enforced by the
	// kernel before the stub sees anything): defaults DefaultDNSRate per
	// second, burst DefaultDNSBurst. Over the cap a packet gets the
	// configuration's verdict.
	Rate  uint32
	Burst uint32
}

// Defaults of DNS.Rate and DNS.Burst.
const (
	DefaultDNSRate  = 500
	DefaultDNSBurst = 1000
)

// dnsRateSet is the dynamic set of the per-uid DNS rate limit. Its
// elements come and go with the traffic: the watchdog checks its presence,
// not its element count.
const dnsRateSet = "dns_rate"

func (d DNS) rate() (rate, burst uint32) {
	rate, burst = d.Rate, d.Burst
	if rate == 0 {
		rate = DefaultDNSRate
	}
	if burst == 0 {
		burst = DefaultDNSBurst
	}
	return rate, burst
}

// Config is the part of the ruleset that is not per task.
type Config struct {
	// Table is the nft table name (family inet). Default "artex_egress".
	Table string
	// Policed lists the uid ranges under the policy: the task uid range, and
	// the legacy shared executor uid while it exists. A policed uid without
	// a task chain is rejected everywhere except the local listeners and DNS.
	Policed []UIDRange
	// LocalTCP and LocalUDP are the ARTEX listeners on loopback that every
	// policed uid may reach: recording proxy, SOCKS5, transparent listener,
	// CDP proxy. They must be loopback addresses.
	LocalTCP []netip.AddrPort
	LocalUDP []netip.AddrPort
	// RelayUDP binds each SOCKS5 UDP relay socket (one loopback port per
	// association) to the uid of its association's owner, at send time:
	// a UDP packet to a relay address is accepted only from a socket of
	// that uid and dropped from every other uid. Unlike every other rule
	// this one is an ownership protection, not a scope decision: it is
	// rendered with a literal drop, so it enforces in Audit too.
	RelayUDP []Relay
	DNS      DNS
	// Deny is added to BuiltinDeny: destinations no task may reach directly
	// even when an allow entry would cover them, such as the container's own
	// addresses and the database host. An Allow that overlaps a deny entry
	// is refused by Validate.
	Deny []netip.Prefix
	// LogPrefix, when set, logs rejected packets (rate limited) with
	// "<prefix>t<uid> ", "<prefix>policed " or "<prefix>deny ".
	LogPrefix string
	// Audit renders every reject as accept (with the log rules, which then
	// need LogPrefix): the calibration mode of ARTEX_TASK_ISOLATION=audit.
	// It confines nothing.
	Audit bool
}

// BuiltinDeny is always denied to policed uids (after the local listeners
// and DNS are accepted): loopback (other tasks' listeners, the server API),
// "this network", link-local (cloud metadata), multicast, reserved and
// broadcast, and the cloud metadata addresses outside link-local.
var BuiltinDeny = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
	netip.MustParsePrefix("168.63.129.16/32"),   // Azure wire server
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"), // v4-mapped never appears on the wire as v6
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("fd00:ec2::254/128"), // AWS IMDS over IPv6
}

const defaultTable = "artex_egress"

var reName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

func (c Config) table() string {
	if c.Table == "" {
		return defaultTable
	}
	return c.Table
}

// Validate checks the configuration and the tasks. Every Render function
// calls it: an invalid input renders nothing.
func Validate(c Config, tasks []Task) error {
	var errs []error
	if !reName.MatchString(c.table()) {
		errs = append(errs, fmt.Errorf("table name %q is not a plain identifier", c.table()))
	}
	if c.Audit && c.LogPrefix == "" {
		errs = append(errs, errors.New("audit mode needs a log prefix: it would record nothing"))
	}
	if len(c.Policed) == 0 {
		errs = append(errs, errors.New("no policed uid range"))
	}
	for _, r := range c.Policed {
		if r.First == 0 || r.Last < r.First {
			errs = append(errs, fmt.Errorf("policed uid range %d-%d is empty or includes root", r.First, r.Last))
		}
	}
	for _, ap := range append(append([]netip.AddrPort{}, c.LocalTCP...), c.LocalUDP...) {
		if !ap.IsValid() || !ap.Addr().Unmap().IsLoopback() || ap.Port() == 0 {
			errs = append(errs, fmt.Errorf("local listener %s must be a loopback address with a port", ap))
		}
	}
	relays := map[netip.AddrPort]bool{}
	for _, r := range c.RelayUDP {
		ap := netip.AddrPortFrom(r.Addr.Addr().Unmap(), r.Addr.Port())
		if !r.Addr.IsValid() || !ap.Addr().IsLoopback() || ap.Port() == 0 {
			errs = append(errs, fmt.Errorf("UDP relay %s must be a loopback address with a port", r.Addr))
			continue
		}
		if relays[ap] {
			errs = append(errs, fmt.Errorf("UDP relay %s appears twice", ap))
		}
		relays[ap] = true
	}
	switch c.DNS.Mode {
	case DNSResolvers:
		for _, r := range c.DNS.Resolvers {
			if !r.IsValid() || r.Port() == 0 {
				errs = append(errs, fmt.Errorf("resolver %s needs an address and a port", r))
			}
		}
	case DNSRedirect:
		if !c.DNS.Stub4.IsValid() || !c.DNS.Stub4.Addr().Is4() || !c.DNS.Stub4.Addr().IsLoopback() || c.DNS.Stub4.Port() == 0 {
			errs = append(errs, fmt.Errorf("DNS stub %s must be an IPv4 loopback address with a port", c.DNS.Stub4))
		}
		if s := c.DNS.Stub6; s.IsValid() && (!s.Addr().Is6() || !s.Addr().IsLoopback() || s.Port() == 0) {
			errs = append(errs, fmt.Errorf("DNS stub %s must be the IPv6 loopback address with a port", s))
		}
	default:
		errs = append(errs, fmt.Errorf("unknown DNS mode %d", c.DNS.Mode))
	}
	deny := c.deny()
	for _, p := range c.Deny {
		if !p.IsValid() {
			errs = append(errs, fmt.Errorf("deny prefix %s is not valid", p))
		}
	}
	seen := map[uint32]bool{}
	for _, t := range tasks {
		if seen[t.UID] {
			errs = append(errs, fmt.Errorf("uid %d appears twice", t.UID))
		}
		seen[t.UID] = true
		if !c.policed(t.UID) {
			errs = append(errs, fmt.Errorf("task uid %d is outside every policed range: its rules would never apply", t.UID))
		}
		for _, a := range t.Allow {
			if err := validAllow(a, deny); err != nil {
				errs = append(errs, fmt.Errorf("uid %d: %w", t.UID, err))
			}
		}
	}
	return errors.Join(errs...)
}

func validAllow(a Allow, deny []netip.Prefix) error {
	if !a.Prefix.IsValid() {
		return fmt.Errorf("allow prefix %s is not valid", a.Prefix)
	}
	if a.Port == 0 && a.Proto != ProtoAny {
		return fmt.Errorf("allow %s: a protocol needs a port (port 0 is the whole host)", a.Prefix)
	}
	if a.Proto > ProtoUDP {
		return fmt.Errorf("allow %s: unknown protocol %d", a.Prefix, a.Proto)
	}
	p := a.Prefix.Masked()
	for _, d := range deny {
		if p.Addr().Is4() == d.Addr().Is4() && p.Overlaps(d) {
			return fmt.Errorf("allow %s overlaps the denied range %s", p, d)
		}
	}
	return nil
}

func (c Config) policed(uid uint32) bool {
	for _, r := range c.Policed {
		if r.contains(uid) {
			return true
		}
	}
	return false
}

func (c Config) deny() []netip.Prefix {
	out := append([]netip.Prefix{}, BuiltinDeny...)
	for _, p := range c.Deny {
		if p.IsValid() {
			out = append(out, p.Masked())
		}
	}
	return out
}

// Render returns the whole ruleset as one nft transaction: the table is
// created when missing, deleted and created again with every task, so the
// kernel switches from the old ruleset to the new one atomically.
func Render(c Config, tasks []Task) (string, error) {
	if err := Validate(c, tasks); err != nil {
		return "", err
	}
	tbl := c.table()
	sorted := append([]Task{}, tasks...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].UID < sorted[j].UID })

	var b strings.Builder
	b.WriteString("# generated by egressfw: do not edit\n")
	fmt.Fprintf(&b, "table inet %s {}\ndelete table inet %s\n", tbl, tbl)
	fmt.Fprintf(&b, "table inet %s {\n", tbl)

	tcp4, tcp6 := splitAddrPorts(c.localTCP())
	udp4, udp6 := splitAddrPorts(c.localUDP())
	writeSet(&b, "local_tcp4", "ipv4_addr . inet_service", false, addrPortElems(tcp4))
	writeSet(&b, "local_tcp6", "ipv6_addr . inet_service", false, addrPortElems(tcp6))
	writeSet(&b, "local_udp4", "ipv4_addr . inet_service", false, addrPortElems(udp4))
	writeSet(&b, "local_udp6", "ipv6_addr . inet_service", false, addrPortElems(udp6))
	for _, s := range c.relaySets() {
		writeSet(&b, s.name, s.typ, false, s.elems)
	}
	if c.DNS.Mode == DNSResolvers {
		d4, d6 := splitAddrPorts(c.DNS.Resolvers)
		writeSet(&b, "dns4", "ipv4_addr . inet_service", false, addrPortElems(d4))
		writeSet(&b, "dns6", "ipv6_addr . inet_service", false, addrPortElems(d6))
	}
	if c.DNS.Mode == DNSRedirect {
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype uid\n\t\tsize 65535\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}\n", dnsRateSet)
	}
	deny4, deny6 := splitPrefixes(c.deny())
	writeSet(&b, "deny4", "ipv4_addr", true, prefixElems(normalizePrefixes(deny4)))
	writeSet(&b, "deny6", "ipv6_addr", true, prefixElems(normalizePrefixes(deny6)))

	var disp []string
	for _, t := range sorted {
		disp = append(disp, fmt.Sprintf("%d : jump %s", t.UID, taskChain(t.UID)))
	}
	b.WriteString("\tmap dispatch {\n\t\ttype uid : verdict\n")
	if len(disp) > 0 {
		fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(disp, ", "))
	}
	b.WriteString("\t}\n")

	for _, t := range sorted {
		e := taskElems(t)
		writeSet(&b, taskSet(t.UID, "any4"), "ipv4_addr", true, e.any4)
		writeSet(&b, taskSet(t.UID, "any6"), "ipv6_addr", true, e.any6)
		writeSet(&b, taskSet(t.UID, "port4"), "ipv4_addr . inet_proto . inet_service", true, e.port4)
		writeSet(&b, taskSet(t.UID, "port6"), "ipv6_addr . inet_proto . inet_service", true, e.port6)
		fmt.Fprintf(&b, "\tchain %s {\n", taskChain(t.UID))
		for _, r := range c.taskRules(t.UID) {
			fmt.Fprintf(&b, "\t\t%s\n", r)
		}
		b.WriteString("\t}\n")
	}

	b.WriteString("\tchain policed {\n")
	for _, r := range c.policedRules() {
		fmt.Fprintf(&b, "\t\t%s\n", r)
	}
	b.WriteString("\t}\n")

	uids := c.uidMatch()
	b.WriteString("\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n")
	for _, r := range relayRules {
		fmt.Fprintf(&b, "\t\t%s\n", r)
	}
	fmt.Fprintf(&b, "\t\tmeta skuid %s jump policed\n", uids)
	// Unreachable while every path through policed ends in a verdict; it keeps
	// the policy closed if a chain is ever edited to fall through.
	fmt.Fprintf(&b, "\t\tmeta skuid %s counter %s\n", uids, c.verdict())
	b.WriteString("\t}\n")

	if c.DNS.Mode == DNSRedirect {
		// dstnat - 1: runs before Docker's own output NAT for 127.0.0.11, so
		// the stub wins for every resolver address.
		fmt.Fprintf(&b, "\tchain dns_redirect {\n\t\ttype nat hook output priority %d; policy accept;\n", dnsRedirectPrio)
		fmt.Fprintf(&b, "\t\tmeta nfproto ipv4 meta skuid %s meta l4proto { tcp, udp } th dport 53 dnat ip to %s\n", uids, c.DNS.Stub4)
		if c.DNS.Stub6.IsValid() {
			fmt.Fprintf(&b, "\t\tmeta nfproto ipv6 meta skuid %s meta l4proto { tcp, udp } th dport 53 dnat ip6 to %s\n", uids, c.DNS.Stub6)
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// RenderTaskUpdate returns the transaction that creates or replaces one
// task's sets, chain and dispatch entry. Other tasks are not touched, and the
// task's old and new allow lists never mix: the flush and the new elements
// commit together. The table must exist (Render).
func RenderTaskUpdate(c Config, t Task) (string, error) {
	if err := Validate(c, []Task{t}); err != nil {
		return "", err
	}
	tbl, ch := c.table(), taskChain(t.UID)
	e := taskElems(t)
	var b strings.Builder
	sets := []struct {
		name, typ string
		elems     []string
	}{
		{taskSet(t.UID, "any4"), "ipv4_addr", e.any4},
		{taskSet(t.UID, "any6"), "ipv6_addr", e.any6},
		{taskSet(t.UID, "port4"), "ipv4_addr . inet_proto . inet_service", e.port4},
		{taskSet(t.UID, "port6"), "ipv6_addr . inet_proto . inet_service", e.port6},
	}
	for _, s := range sets {
		fmt.Fprintf(&b, "add set inet %s %s { type %s; flags interval; }\n", tbl, s.name, s.typ)
		fmt.Fprintf(&b, "flush set inet %s %s\n", tbl, s.name)
		if len(s.elems) > 0 {
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", tbl, s.name, strings.Join(s.elems, ", "))
		}
	}
	fmt.Fprintf(&b, "add chain inet %s %s\nflush chain inet %s %s\n", tbl, ch, tbl, ch)
	for _, r := range c.taskRules(t.UID) {
		fmt.Fprintf(&b, "add rule inet %s %s %s\n", tbl, ch, r)
	}
	fmt.Fprintf(&b, "add element inet %s dispatch { %d : jump %s }\n", tbl, t.UID, ch)
	return b.String(), nil
}

// RenderTaskRemove returns the transaction that removes one task's dispatch
// entry, chain and sets. It succeeds whether or not they exist: each object is
// added (a no-op when present) before it is deleted. Afterwards the uid is
// still policed and reaches only the local listeners and DNS.
func RenderTaskRemove(c Config, uid uint32) (string, error) {
	if err := Validate(c, []Task{{UID: uid}}); err != nil {
		return "", err
	}
	tbl, ch := c.table(), taskChain(uid)
	var b strings.Builder
	fmt.Fprintf(&b, "add chain inet %s %s\n", tbl, ch)
	fmt.Fprintf(&b, "add element inet %s dispatch { %d : jump %s }\n", tbl, uid, ch)
	fmt.Fprintf(&b, "delete element inet %s dispatch { %d }\n", tbl, uid)
	fmt.Fprintf(&b, "flush chain inet %s %s\ndelete chain inet %s %s\n", tbl, ch, tbl, ch)
	for _, s := range []struct{ suffix, typ string }{
		{"any4", "ipv4_addr"}, {"any6", "ipv6_addr"},
		{"port4", "ipv4_addr . inet_proto . inet_service"}, {"port6", "ipv6_addr . inet_proto . inet_service"},
	} {
		name := taskSet(uid, s.suffix)
		fmt.Fprintf(&b, "add set inet %s %s { type %s; flags interval; }\ndelete set inet %s %s\n", tbl, name, s.typ, tbl, name)
	}
	return b.String(), nil
}

// RenderLocal returns the transaction that replaces the local listener sets,
// for listeners whose port is chosen at run time (the CDP proxy).
func RenderLocal(c Config) (string, error) {
	if err := Validate(c, nil); err != nil {
		return "", err
	}
	tbl := c.table()
	tcp4, tcp6 := splitAddrPorts(c.localTCP())
	udp4, udp6 := splitAddrPorts(c.localUDP())
	var b strings.Builder
	for _, s := range []struct {
		name  string
		elems []string
	}{
		{"local_tcp4", addrPortElems(tcp4)}, {"local_tcp6", addrPortElems(tcp6)},
		{"local_udp4", addrPortElems(udp4)}, {"local_udp6", addrPortElems(udp6)},
	} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", tbl, s.name)
		if len(s.elems) > 0 {
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", tbl, s.name, strings.Join(s.elems, ", "))
		}
	}
	return b.String(), nil
}

// RenderRelays returns the transaction that replaces the SOCKS5 UDP relay
// sets with c.RelayUDP: the owner set and the port set are flushed and
// filled in the same transaction, so the kernel never holds a relay port
// without its owner (or the reverse).
func RenderRelays(c Config) (string, error) {
	if err := Validate(c, nil); err != nil {
		return "", err
	}
	tbl := c.table()
	var b strings.Builder
	for _, s := range c.relaySets() {
		fmt.Fprintf(&b, "flush set inet %s %s\n", tbl, s.name)
		if len(s.elems) > 0 {
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", tbl, s.name, strings.Join(s.elems, ", "))
		}
	}
	return b.String(), nil
}

// markRule opens a task chain: every new flow the uid's chain judges gets
// the uid as conntrack mark (design 5.7.1), whatever its verdict, so a
// revocation can find the uid's direct flows by mark (FlushConntrack) and
// delete them with their NAT bindings. A statement, not a verdict: it judges
// nothing and is the same in Audit.
//
// The mark is a literal per chain, not "ct mark set meta skuid" in output:
// nft before 1.1 (the image's Debian bookworm nft 1.0.6) refuses to assign a
// uid to a mark ("datatype mismatch: expected packet mark, expression has type
// user ID"), so that rule failed every transaction in the image. Flows that
// policed accepts before the dispatch (the local listeners, DNS) stay
// unmarked; no teardown selects them: they are kept by every allow list.
func markRule(uid uint32) string {
	return fmt.Sprintf("ct state new ct mark set %d", uid)
}

// relayRules open the output chain, for every uid (policed or not) and in
// every mode: a UDP packet to a relay is accepted from the relay's owner
// (address . port . socket uid, read from the sending socket when the
// packet is sent) and dropped from anyone else. Two sets, because nft cannot
// compare a packet field with a map lookup's value; RenderRelays always
// rewrites both in one transaction. The drop is literal: Audit does not
// soften an ownership protection.
var relayRules = []string{
	"meta l4proto udp ip daddr . udp dport . meta skuid @relay_own4 accept",
	"meta l4proto udp ip daddr . udp dport @relay_port4 counter drop",
	"meta l4proto udp ip6 daddr . udp dport . meta skuid @relay_own6 accept",
	"meta l4proto udp ip6 daddr . udp dport @relay_port6 counter drop",
}

type relaySet struct {
	name, typ string
	elems     []string
}

// relaySets are the owner and port sets of c.RelayUDP, sorted.
func (c Config) relaySets() []relaySet {
	rs := append([]Relay(nil), c.RelayUDP...)
	for i := range rs {
		rs[i].Addr = netip.AddrPortFrom(rs[i].Addr.Addr().Unmap(), rs[i].Addr.Port())
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].Addr.Compare(rs[j].Addr) < 0 })
	var own4, own6, port4, port6 []string
	for _, r := range rs {
		ap := fmt.Sprintf("%s . %d", r.Addr.Addr(), r.Addr.Port())
		own := fmt.Sprintf("%s . %d", ap, r.UID)
		if r.Addr.Addr().Is4() {
			own4, port4 = append(own4, own), append(port4, ap)
		} else {
			own6, port6 = append(own6, own), append(port6, ap)
		}
	}
	return []relaySet{
		{"relay_own4", "ipv4_addr . inet_service . uid", own4},
		{"relay_port4", "ipv4_addr . inet_service", port4},
		{"relay_own6", "ipv6_addr . inet_service . uid", own6},
		{"relay_port6", "ipv6_addr . inet_service", port6},
	}
}

const rejectVerdict = "reject with icmpx admin-prohibited"

func taskChain(uid uint32) string              { return fmt.Sprintf("t%d", uid) }
func taskSet(uid uint32, suffix string) string { return fmt.Sprintf("t%d_%s", uid, suffix) }

func (c Config) uidMatch() string {
	parts := make([]string, 0, len(c.Policed))
	for _, r := range c.Policed {
		parts = append(parts, r.nft())
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// The DNS stub is a local listener in redirect mode: the filter sees the
// packet after the NAT chain translated it.
func (c Config) localTCP() []netip.AddrPort {
	out := append([]netip.AddrPort{}, c.LocalTCP...)
	if c.DNS.Mode == DNSRedirect {
		out = appendValid(out, c.DNS.Stub4, c.DNS.Stub6)
	}
	return out
}

func (c Config) localUDP() []netip.AddrPort {
	out := append([]netip.AddrPort{}, c.LocalUDP...)
	if c.DNS.Mode == DNSRedirect {
		out = appendValid(out, c.DNS.Stub4, c.DNS.Stub6)
	}
	return out
}

func appendValid(out []netip.AddrPort, aps ...netip.AddrPort) []netip.AddrPort {
	for _, ap := range aps {
		if ap.IsValid() {
			out = append(out, ap)
		}
	}
	return out
}

func (c Config) policedRules() []string {
	var rules []string
	if c.DNS.Mode == DNSRedirect {
		// First: every packet to the stub (redirected, or sent to it
		// directly) counts against its uid's bucket before the local
		// listeners accept it.
		rate, burst := c.DNS.rate()
		limit := fmt.Sprintf("update @%s { meta skuid limit rate over %d/second burst %d packets } counter %s", dnsRateSet, rate, burst, c.verdict())
		rules = append(rules, fmt.Sprintf("meta l4proto { tcp, udp } ip daddr %s th dport %d %s", c.DNS.Stub4.Addr(), c.DNS.Stub4.Port(), limit))
		if s6 := c.DNS.Stub6; s6.IsValid() {
			rules = append(rules, fmt.Sprintf("meta l4proto { tcp, udp } ip6 daddr %s th dport %d %s", s6.Addr(), s6.Port(), limit))
		}
	}
	rules = append(rules,
		"meta l4proto tcp ip daddr . tcp dport @local_tcp4 accept",
		"meta l4proto tcp ip6 daddr . tcp dport @local_tcp6 accept",
		"meta l4proto udp ip daddr . udp dport @local_udp4 accept",
		"meta l4proto udp ip6 daddr . udp dport @local_udp6 accept",
	)
	if c.DNS.Mode == DNSResolvers {
		rules = append(rules,
			"meta nfproto ipv4 meta l4proto { tcp, udp } ct original ip daddr . ct original proto-dst @dns4 accept",
			"meta nfproto ipv6 meta l4proto { tcp, udp } ct original ip6 daddr . ct original proto-dst @dns6 accept",
		)
	}
	if c.DNS.Mode == DNSRedirect && !c.DNS.Stub6.IsValid() {
		// No IPv6 stub: dns_redirect translates only IPv4, so an IPv6
		// port-53 packet reaches the filter with its own destination. It is
		// refused before the task chains, so a pinned IPv6 host (an any-port
		// pin) is no resolver either: every DNS query goes to the stub.
		rules = append(rules, "meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 counter "+c.verdict())
	}
	if c.LogPrefix != "" {
		rules = append(rules,
			fmt.Sprintf("ip daddr @deny4 limit rate 10/second log prefix %q level info", c.LogPrefix+"deny "),
			fmt.Sprintf("ip6 daddr @deny6 limit rate 10/second log prefix %q level info", c.LogPrefix+"deny "),
		)
	}
	rules = append(rules,
		"ip daddr @deny4 counter "+c.verdict(),
		"ip6 daddr @deny6 counter "+c.verdict(),
		"meta skuid vmap @dispatch",
	)
	if c.LogPrefix != "" {
		rules = append(rules, fmt.Sprintf("limit rate 10/second log prefix %q level info", c.LogPrefix+"policed "))
	}
	return append(rules, "counter "+c.verdict())
}

// verdict is the final verdict of a policed packet that matched nothing.
func (c Config) verdict() string {
	if c.Audit {
		return "accept"
	}
	return rejectVerdict
}

func (c Config) taskRules(uid uint32) []string {
	rules := []string{
		markRule(uid),
		fmt.Sprintf("ip daddr @%s accept", taskSet(uid, "any4")),
		fmt.Sprintf("ip6 daddr @%s accept", taskSet(uid, "any6")),
		// The protocol inside the concatenation is ip protocol / ip6 nexthdr,
		// not meta l4proto: with nft 1.0.6 (the image's) the kernel refuses a
		// lookup of meta l4proto in an interval concatenation ("Operation not
		// supported"), so every transaction with a port pin failed. ip6
		// nexthdr is the first next header: a packet with an extension header
		// before TCP/UDP matches no port entry and is refused (fail closed).
		fmt.Sprintf("meta l4proto { tcp, udp } ip daddr . ip protocol . th dport @%s accept", taskSet(uid, "port4")),
		fmt.Sprintf("meta l4proto { tcp, udp } ip6 daddr . ip6 nexthdr . th dport @%s accept", taskSet(uid, "port6")),
	}
	if c.LogPrefix != "" {
		rules = append(rules, fmt.Sprintf("limit rate 10/second log prefix %q level info", fmt.Sprintf("%st%d ", c.LogPrefix, uid)))
	}
	// The chain ends in a verdict of its own: it never returns to policed.
	return append(rules, "counter "+c.verdict())
}

func writeSet(b *strings.Builder, name, typ string, interval bool, elems []string) {
	fmt.Fprintf(b, "\tset %s {\n\t\ttype %s\n", name, typ)
	if interval {
		b.WriteString("\t\tflags interval\n")
	}
	if len(elems) > 0 {
		fmt.Fprintf(b, "\t\telements = { %s }\n", strings.Join(elems, ", "))
	}
	b.WriteString("\t}\n")
}

type elems struct{ any4, any6, port4, port6 []string }

type portKey struct {
	proto Proto
	port  uint16
}

// taskElems normalises a task's allow list into set elements: addresses are
// unmapped and masked, every entry covered by a wider one is dropped (nft
// refuses overlapping intervals in a concatenated set), a port entry covered
// by a whole-host entry is dropped, and ProtoAny with a port becomes a TCP
// and a UDP element. The output is sorted, so a render is deterministic.
func taskElems(t Task) elems {
	var any4, any6 []netip.Prefix
	ports := map[portKey][]netip.Prefix{}
	for _, a := range t.Allow {
		p := unmapPrefix(a.Prefix)
		if a.Port == 0 {
			if p.Addr().Is4() {
				any4 = append(any4, p)
			} else {
				any6 = append(any6, p)
			}
			continue
		}
		protos := []Proto{a.Proto}
		if a.Proto == ProtoAny {
			protos = []Proto{ProtoTCP, ProtoUDP}
		}
		for _, pr := range protos {
			k := portKey{pr, a.Port}
			ports[k] = append(ports[k], p)
		}
	}
	any4, any6 = normalizePrefixes(any4), normalizePrefixes(any6)
	var e elems
	e.any4, e.any6 = prefixElems(any4), prefixElems(any6)
	keys := make([]portKey, 0, len(ports))
	for k := range ports {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].proto != keys[j].proto {
			return keys[i].proto < keys[j].proto
		}
		return keys[i].port < keys[j].port
	})
	for _, k := range keys {
		for _, p := range normalizePrefixes(ports[k]) {
			if coveredBy(p, any4) || coveredBy(p, any6) {
				continue
			}
			el := fmt.Sprintf("%s . %s . %d", prefixElem(p), k.proto, k.port)
			if p.Addr().Is4() {
				e.port4 = append(e.port4, el)
			} else {
				e.port6 = append(e.port6, el)
			}
		}
	}
	return e
}

func unmapPrefix(p netip.Prefix) netip.Prefix {
	a := p.Addr()
	if a.Is4In6() {
		bits := p.Bits() - 96
		if bits < 0 {
			bits = 0
		}
		return netip.PrefixFrom(a.Unmap(), bits).Masked()
	}
	return p.Masked()
}

// normalizePrefixes masks, sorts and removes duplicates and prefixes
// contained in another. Two prefixes either nest or are disjoint, so the
// result has no overlap.
func normalizePrefixes(in []netip.Prefix) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		ps = append(ps, p.Masked())
	}
	sort.Slice(ps, func(i, j int) bool {
		if c := ps[i].Addr().Compare(ps[j].Addr()); c != 0 {
			return c < 0
		}
		return ps[i].Bits() < ps[j].Bits()
	})
	var out []netip.Prefix
	for _, p := range ps {
		if coveredBy(p, out) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func coveredBy(p netip.Prefix, list []netip.Prefix) bool {
	for _, q := range list {
		if q.Addr().Is4() == p.Addr().Is4() && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func prefixElem(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

func prefixElems(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, prefixElem(p))
	}
	return out
}

func splitPrefixes(ps []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range ps {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

func splitAddrPorts(aps []netip.AddrPort) (v4, v6 []netip.AddrPort) {
	seen := map[netip.AddrPort]bool{}
	for _, ap := range aps {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if seen[ap] {
			continue
		}
		seen[ap] = true
		if ap.Addr().Is4() {
			v4 = append(v4, ap)
		} else {
			v6 = append(v6, ap)
		}
	}
	sort.Slice(v4, func(i, j int) bool { return v4[i].Compare(v4[j]) < 0 })
	sort.Slice(v6, func(i, j int) bool { return v6[i].Compare(v6[j]) < 0 })
	return v4, v6
}

func addrPortElems(aps []netip.AddrPort) []string {
	out := make([]string, 0, len(aps))
	for _, ap := range aps {
		out = append(out, fmt.Sprintf("%s . %d", ap.Addr(), ap.Port()))
	}
	return out
}
