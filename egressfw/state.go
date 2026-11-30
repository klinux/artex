package egressfw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
)

// Generation marker and the watchdog's view of the table (design 5.10,
// "table flushed/changed by someone else").
//
// Every ruleset carries a set "generation" (type mark) that no rule reads:
// it holds one number, written in the same transaction as each change the
// server makes (RenderGeneration appended to the script). The watchdog
// compares the generation and the structure of the table in the kernel
// (Inspect) with what the server last applied (Expect): a deleted table, a
// table recreated by someone else, a flushed chain or set, an extra or a
// missing dispatch entry are all reported by Diff.

// generationSet is the name of the marker set.
const generationSet = "generation"

// ErrTableAbsent is returned by Inspect when the table does not exist.
var ErrTableAbsent = errors.New("the nft table does not exist")

// RenderGeneration returns the commands that set the table's generation
// marker to gen. Append it to a Render, RenderTaskUpdate, RenderTaskRemove,
// RenderLocal or RenderRelays script: nft -f commits the whole script as one transaction.
func RenderGeneration(c Config, gen uint32) (string, error) {
	if !reName.MatchString(c.table()) {
		return "", fmt.Errorf("table name %q is not a plain identifier", c.table())
	}
	tbl := c.table()
	return fmt.Sprintf("add set inet %s %s { type mark; }\nflush set inet %s %s\nadd element inet %s %s { %d }\n",
		tbl, generationSet, tbl, generationSet, tbl, generationSet, gen), nil
}

// CheckAllow reports whether Validate would refuse the allow entry (a
// destination overlapping the deny set, a protocol without a port). A caller
// that builds allow lists from stored data drops such an entry instead of
// letting it refuse the whole render.
func (c Config) CheckAllow(a Allow) error {
	return validAllow(a, c.deny())
}

// PolicesUID reports whether uid lies in one of the policed ranges.
func (c Config) PolicesUID(uid uint32) bool { return c.policed(uid) }

// State is the structure of the table: what Diff compares.
type State struct {
	Generation    uint32
	HasGeneration bool
	// Chains maps a chain name to its rule count.
	Chains map[string]int
	// OutputHooked: the chain "output" is a base chain on the output hook.
	OutputHooked bool
	// Sets maps a set name to its element count (the generation marker and
	// the dispatch map are not in it).
	Sets map[string]int
	// Dispatch maps a uid to the chain its dispatch entry jumps to.
	Dispatch map[uint32]string
	// DNSRedirect: the nat chain dns_redirect exists on the output hook at
	// priority -101.
	DNSRedirect bool
	// CTMarked lists the task chains whose rules set the conntrack mark of a
	// new flow to the chain's uid (markRule), which the direct-flow teardown
	// relies on.
	CTMarked map[string]bool
	// DNSRate: the dynamic set of the per-uid DNS rate limit exists (its
	// element count is not compared: it follows the traffic).
	DNSRate bool
}

// Expect returns the State that Render(c, tasks) followed by
// RenderGeneration(c, gen) leaves in the kernel. tasks must be valid
// (Validate).
func Expect(c Config, tasks []Task, gen uint32) State {
	s := State{Generation: gen, HasGeneration: true, OutputHooked: true,
		Chains: map[string]int{}, Sets: map[string]int{}, Dispatch: map[uint32]string{}, CTMarked: map[string]bool{}}
	tcp4, tcp6 := splitAddrPorts(c.localTCP())
	udp4, udp6 := splitAddrPorts(c.localUDP())
	s.Sets["local_tcp4"], s.Sets["local_tcp6"] = len(tcp4), len(tcp6)
	s.Sets["local_udp4"], s.Sets["local_udp6"] = len(udp4), len(udp6)
	for _, r := range c.relaySets() {
		s.Sets[r.name] = len(r.elems)
	}
	if c.DNS.Mode == DNSResolvers {
		d4, d6 := splitAddrPorts(c.DNS.Resolvers)
		s.Sets["dns4"], s.Sets["dns6"] = len(d4), len(d6)
	}
	deny4, deny6 := splitPrefixes(c.deny())
	s.Sets["deny4"], s.Sets["deny6"] = len(normalizePrefixes(deny4)), len(normalizePrefixes(deny6))
	for _, t := range tasks {
		e := taskElems(t)
		s.Sets[taskSet(t.UID, "any4")] = len(e.any4)
		s.Sets[taskSet(t.UID, "any6")] = len(e.any6)
		s.Sets[taskSet(t.UID, "port4")] = len(e.port4)
		s.Sets[taskSet(t.UID, "port6")] = len(e.port6)
		s.Chains[taskChain(t.UID)] = len(c.taskRules(t.UID))
		s.Dispatch[t.UID] = taskChain(t.UID)
		s.CTMarked[taskChain(t.UID)] = true
	}
	s.Chains["policed"] = len(c.policedRules())
	s.Chains["output"] = len(relayRules) + 2
	if c.DNS.Mode == DNSRedirect {
		n := 1
		if c.DNS.Stub6.IsValid() {
			n = 2
		}
		s.Chains["dns_redirect"] = n
		s.DNSRedirect = true
		s.DNSRate = true
	}
	return s
}

// Diff lists the differences between the expected state s and the state got
// read from the kernel; empty means they match.
func (s State) Diff(got State) []string {
	var d []string
	switch {
	case !got.HasGeneration:
		d = append(d, "generation marker missing")
	case got.Generation != s.Generation:
		d = append(d, fmt.Sprintf("generation %d, expected %d", got.Generation, s.Generation))
	}
	if !got.OutputHooked {
		d = append(d, "chain output is not on the output hook")
	}
	for _, chain := range sortedKeys(s.CTMarked) {
		if !got.CTMarked[chain] {
			d = append(d, "ct mark rule missing from chain "+chain)
		}
	}
	if got.DNSRedirect != s.DNSRedirect {
		d = append(d, fmt.Sprintf("dns_redirect present=%t, expected %t", got.DNSRedirect, s.DNSRedirect))
	}
	if got.DNSRate != s.DNSRate {
		d = append(d, fmt.Sprintf("set %s present=%t, expected %t", dnsRateSet, got.DNSRate, s.DNSRate))
	}
	d = append(d, diffCounts("chain", "rules", s.Chains, got.Chains)...)
	d = append(d, diffCounts("set", "elements", s.Sets, got.Sets)...)
	for _, uid := range sortedUIDs(s.Dispatch, got.Dispatch) {
		want, wok := s.Dispatch[uid]
		have, hok := got.Dispatch[uid]
		switch {
		case wok && !hok:
			d = append(d, fmt.Sprintf("dispatch entry of uid %d missing", uid))
		case !wok && hok:
			d = append(d, fmt.Sprintf("unexpected dispatch entry uid %d -> %s", uid, have))
		case want != have:
			d = append(d, fmt.Sprintf("dispatch entry of uid %d -> %s, expected %s", uid, have, want))
		}
	}
	return d
}

func diffCounts(kind, unit string, want, got map[string]int) []string {
	names := map[string]bool{}
	for n := range want {
		names[n] = true
	}
	for n := range got {
		names[n] = true
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	var d []string
	for _, n := range sorted {
		w, wok := want[n]
		g, gok := got[n]
		switch {
		case wok && !gok:
			d = append(d, fmt.Sprintf("%s %s missing", kind, n))
		case !wok && gok:
			d = append(d, fmt.Sprintf("unexpected %s %s", kind, n))
		case w != g:
			d = append(d, fmt.Sprintf("%s %s has %d %s, expected %d", kind, n, g, unit, w))
		}
	}
	return d
}

func sortedUIDs(a, b map[uint32]string) []uint32 {
	seen := map[uint32]bool{}
	var out []uint32
	for _, m := range []map[uint32]string{a, b} {
		for u := range m {
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Inspect reads the table from the kernel (nft -j list table inet <table>).
// A missing table is ErrTableAbsent.
func Inspect(ctx context.Context, table string) (State, error) {
	if table == "" {
		table = defaultTable
	}
	if !reName.MatchString(table) {
		return State{}, fmt.Errorf("table name %q is not a plain identifier", table)
	}
	cmd := exec.CommandContext(ctx, NFT, "-j", "list", "table", "inet", table)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if strings.Contains(msg, "No such file or directory") {
			return State{}, ErrTableAbsent
		}
		return State{}, fmt.Errorf("nft -j list table inet %s: %w: %s", table, err, msg)
	}
	return ParseState(out.Bytes(), table)
}

// ParseState reads the JSON listing of a table (nft -j list table).
func ParseState(raw []byte, table string) (State, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return State{}, fmt.Errorf("parse the nft listing: %w", err)
	}
	s := State{Chains: map[string]int{}, Sets: map[string]int{}, Dispatch: map[uint32]string{}}
	tableSeen := false
	for _, obj := range doc.Nftables {
		for kind, body := range obj {
			switch kind {
			case "table":
				var t struct{ Name, Family string }
				if json.Unmarshal(body, &t) == nil && t.Name == table && t.Family == "inet" {
					tableSeen = true
				}
			case "chain":
				var c struct {
					Name, Table, Hook, Type string
					Prio                    *int
				}
				if err := json.Unmarshal(body, &c); err != nil {
					return State{}, fmt.Errorf("parse chain: %w", err)
				}
				if c.Table != table {
					continue
				}
				if _, ok := s.Chains[c.Name]; !ok {
					s.Chains[c.Name] = 0
				}
				if c.Name == "output" {
					s.OutputHooked = c.Hook == "output" && c.Type == "filter"
				}
				if c.Name == "dns_redirect" {
					// At dstnat - 1 only: a later priority lets Docker's own
					// NAT for 127.0.0.11 translate first, past the stub.
					s.DNSRedirect = c.Hook == "output" && c.Type == "nat" && c.Prio != nil && *c.Prio == dnsRedirectPrio
				}
			case "rule":
				var r struct {
					Chain, Table string
					Expr         []json.RawMessage
				}
				if err := json.Unmarshal(body, &r); err != nil {
					return State{}, fmt.Errorf("parse rule: %w", err)
				}
				if r.Table == table {
					s.Chains[r.Chain]++
					if uid, ok := setsCTMark(r.Expr); ok && r.Chain == taskChain(uid) {
						if s.CTMarked == nil {
							s.CTMarked = map[string]bool{}
						}
						s.CTMarked[r.Chain] = true
					}
				}
			case "set":
				var st struct {
					Name, Table string
					Elem        json.RawMessage
				}
				if err := json.Unmarshal(body, &st); err != nil {
					return State{}, fmt.Errorf("parse set: %w", err)
				}
				if st.Table != table {
					continue
				}
				elems, err := elemList(st.Elem)
				if err != nil {
					return State{}, fmt.Errorf("parse set %s: %w", st.Name, err)
				}
				if st.Name == dnsRateSet {
					s.DNSRate = true
					continue
				}
				if st.Name == generationSet {
					if len(elems) == 1 {
						if n, err := strconv.ParseUint(strings.TrimSpace(string(elems[0])), 10, 32); err == nil {
							s.Generation, s.HasGeneration = uint32(n), true
						}
					}
					continue
				}
				s.Sets[st.Name] = len(elems)
			case "map":
				var mp struct {
					Name, Table string
					Elem        json.RawMessage
				}
				if err := json.Unmarshal(body, &mp); err != nil {
					return State{}, fmt.Errorf("parse map: %w", err)
				}
				if mp.Table != table || mp.Name != "dispatch" {
					continue
				}
				elems, err := elemList(mp.Elem)
				if err != nil {
					return State{}, fmt.Errorf("parse map dispatch: %w", err)
				}
				for _, e := range elems {
					var pair []json.RawMessage
					if err := json.Unmarshal(e, &pair); err != nil || len(pair) != 2 {
						return State{}, fmt.Errorf("parse a dispatch entry %s", e)
					}
					uid, err := strconv.ParseUint(strings.TrimSpace(string(pair[0])), 10, 32)
					if err != nil {
						return State{}, fmt.Errorf("parse a dispatch uid %s", pair[0])
					}
					var v struct {
						Jump *struct{ Target string } `json:"jump"`
					}
					target := "?"
					if json.Unmarshal(pair[1], &v) == nil && v.Jump != nil {
						target = v.Jump.Target
					}
					s.Dispatch[uint32(uid)] = target
				}
			}
		}
	}
	if !tableSeen {
		return State{}, ErrTableAbsent
	}
	return s, nil
}

// setsCTMark returns the mark a rule's expressions set with the statement
// "ct mark set <number>" (in JSON: a mangle of the ct key mark with a
// number).
func setsCTMark(expr []json.RawMessage) (uint32, bool) {
	for _, e := range expr {
		var m struct {
			Mangle *struct {
				Key struct {
					Ct *struct{ Key string } `json:"ct"`
				} `json:"key"`
				Value json.RawMessage `json:"value"`
			} `json:"mangle"`
		}
		if json.Unmarshal(e, &m) != nil || m.Mangle == nil || m.Mangle.Key.Ct == nil || m.Mangle.Key.Ct.Key != "mark" {
			continue
		}
		var v uint32
		if json.Unmarshal(m.Mangle.Value, &v) == nil {
			return v, true
		}
	}
	return 0, false
}

// elemList returns the elements of a set or map listing: absent (empty), a
// list, or (defensively) a single element.
func elemList(raw json.RawMessage) ([]json.RawMessage, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if raw[0] == '[' {
		var l []json.RawMessage
		if err := json.Unmarshal(raw, &l); err != nil {
			return nil, err
		}
		return l, nil
	}
	return []json.RawMessage{raw}, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
