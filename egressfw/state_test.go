package egressfw

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestRenderGeneration(t *testing.T) {
	g, err := RenderGeneration(baseConfig(), 7)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"add set inet artex_egress generation { type mark; }",
		"flush set inet artex_egress generation",
		"add element inet artex_egress generation { 7 }",
	}
	if got := lines(g); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got %q", got)
	}
	c := baseConfig()
	c.Table = "bad name"
	if _, err := RenderGeneration(c, 1); err == nil {
		t.Fatal("a bad table name must be refused")
	}
}

func TestCheckAllow(t *testing.T) {
	c := baseConfig()
	if err := c.CheckAllow(Allow{Prefix: pfx("203.0.113.7/32")}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []Allow{
		{Prefix: pfx("172.18.0.5/32")}, // the configured deny
		{Prefix: pfx("127.0.0.1/32")},
		{Prefix: pfx("0.0.0.0/0")},
		{Prefix: pfx("203.0.113.7/32"), Proto: ProtoTCP}, // protocol without a port
	} {
		if err := c.CheckAllow(a); err == nil {
			t.Errorf("%+v must be refused", a)
		}
	}
	if !c.PolicesUID(20001) || c.PolicesUID(10001) {
		t.Fatal("PolicesUID")
	}
}

// listing is what `nft -j list table inet artex_egress` prints for
// Render(baseConfig(), tasks) + RenderGeneration(.., 3): the shape checked
// against nft 1.1 (the netns tests compare a real listing too).
const listing = `{"nftables": [{"metainfo": {"version": "1.1.7", "json_schema_version": 1}},
{"table": {"family": "inet", "name": "artex_egress", "handle": 2}},
{"set": {"family": "inet", "name": "local_tcp4", "table": "artex_egress", "type": ["ipv4_addr", "inet_service"], "elem": [{"concat": ["127.0.0.1", 1080]}, {"concat": ["127.0.0.1", 8080]}]}},
{"set": {"family": "inet", "name": "local_tcp6", "table": "artex_egress", "type": ["ipv6_addr", "inet_service"]}},
{"set": {"family": "inet", "name": "local_udp4", "table": "artex_egress", "type": ["ipv4_addr", "inet_service"]}},
{"set": {"family": "inet", "name": "local_udp6", "table": "artex_egress", "type": ["ipv6_addr", "inet_service"]}},
{"set": {"family": "inet", "name": "dns4", "table": "artex_egress", "elem": [{"concat": ["127.0.0.11", 53]}]}},
{"set": {"family": "inet", "name": "dns6", "table": "artex_egress"}},
{"set": {"family": "inet", "name": "relay_own4", "table": "artex_egress"}},
{"set": {"family": "inet", "name": "relay_port4", "table": "artex_egress"}},
{"set": {"family": "inet", "name": "relay_own6", "table": "artex_egress"}},
{"set": {"family": "inet", "name": "relay_port6", "table": "artex_egress"}},
{"set": {"family": "inet", "name": "deny4", "table": "artex_egress", "flags": ["interval"], "elem": [1,2,3,4,5,6,7,8]}},
{"set": {"family": "inet", "name": "deny6", "table": "artex_egress", "flags": ["interval"], "elem": [1,2,3,4,5,6]}},
{"map": {"family": "inet", "name": "dispatch", "table": "artex_egress", "type": "uid", "map": "verdict", "elem": [[20001, {"jump": {"target": "t20001"}}]]}},
{"set": {"family": "inet", "name": "t20001_any4", "table": "artex_egress", "flags": ["interval"], "elem": [{"prefix": {"addr": "203.0.113.0", "len": 24}}]}},
{"set": {"family": "inet", "name": "t20001_any6", "table": "artex_egress", "flags": ["interval"]}},
{"set": {"family": "inet", "name": "t20001_port4", "table": "artex_egress", "flags": ["interval"], "elem": [{"concat": ["198.51.100.7", "tcp", 443]}]}},
{"set": {"family": "inet", "name": "t20001_port6", "table": "artex_egress", "flags": ["interval"]}},
{"set": {"family": "inet", "name": "generation", "table": "artex_egress", "type": "mark", "elem": [3]}},
{"chain": {"family": "inet", "table": "artex_egress", "name": "t20001"}},
{"chain": {"family": "inet", "table": "artex_egress", "name": "policed"}},
{"chain": {"family": "inet", "table": "artex_egress", "name": "output", "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}},
{"chain": {"family": "inet", "table": "other", "name": "output", "type": "filter", "hook": "output"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "t20001", "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}}, {"mangle": {"key": {"ct": {"key": "mark"}}, "value": 20001}}]}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "t20001"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "t20001"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "t20001"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "t20001"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "t20001"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "policed"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "policed"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "policed"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "policed"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "policed"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "policed"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "policed"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "policed"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "policed"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "policed"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "output"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "output"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "output"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "output"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "output"}},
{"rule": {"family": "inet", "table": "artex_egress", "chain": "output"}},
{"rule": {"family": "inet", "table": "other", "chain": "output"}}
]}`

func stateTasks() []Task {
	return []Task{{UID: 20001, Allow: []Allow{
		{Prefix: pfx("203.0.113.0/24")},
		{Prefix: pfx("203.0.113.9/32")}, // nested: normalised away
		{Prefix: pfx("198.51.100.7/32"), Proto: ProtoTCP, Port: 443},
	}}}
}

func TestExpectMatchesListing(t *testing.T) {
	c := baseConfig()
	got, err := ParseState([]byte(listing), "artex_egress")
	if err != nil {
		t.Fatal(err)
	}
	want := Expect(c, stateTasks(), 3)
	if d := want.Diff(got); len(d) != 0 {
		t.Fatalf("diff: %q", d)
	}
	if got.Dispatch[20001] != "t20001" || got.Generation != 3 {
		t.Fatalf("parsed %+v", got)
	}
}

func TestDiffReportsDrift(t *testing.T) {
	c := baseConfig()
	base, err := ParseState([]byte(listing), "artex_egress")
	if err != nil {
		t.Fatal(err)
	}
	want := Expect(c, stateTasks(), 3)
	cases := map[string]func(s *State){
		"generation 4, expected 3":                  func(s *State) { s.Generation = 4 },
		"generation marker missing":                 func(s *State) { s.HasGeneration = false },
		"chain output is not on the output hook":    func(s *State) { s.OutputHooked = false },
		"chain policed has 0 rules, expected 10":    func(s *State) { s.Chains["policed"] = 0 },
		"set t20001_any4 has 3 elements":            func(s *State) { s.Sets["t20001_any4"] = 3 },
		"dispatch entry of uid 20001 missing":       func(s *State) { delete(s.Dispatch, 20001) },
		"unexpected dispatch entry uid 20002":       func(s *State) { s.Dispatch[20002] = "t20001" },
		"chain t20001 missing":                      func(s *State) { delete(s.Chains, "t20001") },
		"dns_redirect present=true, expected false": func(s *State) { s.DNSRedirect = true },
		"ct mark rule missing from chain t20001":    func(s *State) { delete(s.CTMarked, "t20001") },
	}
	for want0, mutate := range cases {
		s := cloneState(base)
		mutate(&s)
		d := strings.Join(want.Diff(s), "; ")
		if !strings.Contains(d, want0) {
			t.Errorf("mutation %q: diff %q", want0, d)
		}
	}
	// Another task in the expectation, absent from the kernel.
	more := Expect(c, append(stateTasks(), Task{UID: 20002}), 3)
	if d := strings.Join(more.Diff(base), "; "); !strings.Contains(d, "dispatch entry of uid 20002 missing") || !strings.Contains(d, "chain t20002 missing") {
		t.Fatalf("diff %q", d)
	}
}

func cloneState(s State) State {
	out := s
	out.Chains, out.Sets, out.Dispatch = map[string]int{}, map[string]int{}, map[uint32]string{}
	for k, v := range s.Chains {
		out.Chains[k] = v
	}
	for k, v := range s.Sets {
		out.Sets[k] = v
	}
	for k, v := range s.Dispatch {
		out.Dispatch[k] = v
	}
	if s.CTMarked != nil {
		out.CTMarked = map[string]bool{}
		for k, v := range s.CTMarked {
			out.CTMarked[k] = v
		}
	}
	return out
}

// A mutation of a clone leaves the base state untouched (the drift cases
// share one parsed base).
func TestCloneStateIsDeep(t *testing.T) {
	base, err := ParseState([]byte(listing), "artex_egress")
	if err != nil {
		t.Fatal(err)
	}
	if !base.CTMarked["t20001"] {
		t.Fatalf("the listing marks t20001: %+v", base.CTMarked)
	}
	c := cloneState(base)
	delete(c.CTMarked, "t20001")
	c.Chains["policed"], c.Sets["t20001_any4"], c.Dispatch[20009] = 99, 99, "t20009"
	if !base.CTMarked["t20001"] || base.Chains["policed"] == 99 || base.Sets["t20001_any4"] == 99 || base.Dispatch[20009] != "" {
		t.Fatalf("the clone shares maps with the base: %+v", base)
	}
}

func TestParseStateAbsentTable(t *testing.T) {
	_, err := ParseState([]byte(`{"nftables": [{"metainfo": {}}, {"table": {"family": "inet", "name": "other"}}]}`), "artex_egress")
	if !errors.Is(err, ErrTableAbsent) {
		t.Fatalf("err %v", err)
	}
	if _, err := ParseState([]byte(`not json`), "artex_egress"); err == nil {
		t.Fatal("garbage must not parse")
	}
}

func TestExpectDNSRedirect(t *testing.T) {
	c := baseConfig()
	c.DNS = DNS{Mode: DNSRedirect, Stub4: ap("127.0.0.1:5353")}
	s := Expect(c, nil, 1)
	if !s.DNSRedirect || s.Chains["dns_redirect"] != 1 || s.Sets["local_udp4"] != 1 || s.Sets["local_tcp4"] != 3 {
		t.Fatalf("%+v", s)
	}
	if _, ok := s.Sets["dns4"]; ok {
		t.Fatal("redirect mode has no resolver sets")
	}
}

// TestParseStateDNSRedirectPriority: the nat chain counts as the redirect
// only on the output hook at priority -101 (before Docker's own NAT).
func TestParseStateDNSRedirectPriority(t *testing.T) {
	doc := func(chain string) []byte {
		return []byte(`{"nftables": [{"table": {"family": "inet", "name": "artex_egress"}}, ` + chain + `]}`)
	}
	for prio, want := range map[string]bool{`"prio": -101,`: true, `"prio": -100,`: false, `"prio": 0,`: false, ``: false} {
		s, err := ParseState(doc(`{"chain": {"family": "inet", "table": "artex_egress", "name": "dns_redirect", "type": "nat", "hook": "output", `+prio+` "policy": "accept"}}`), "artex_egress")
		if err != nil {
			t.Fatal(err)
		}
		if s.DNSRedirect != want {
			t.Errorf("%q: DNSRedirect %v, want %v", prio, s.DNSRedirect, want)
		}
	}
	c := baseConfig()
	c.DNS = DNS{Mode: DNSRedirect, Stub4: ap("127.0.0.1:5353")}
	moved, _ := ParseState(doc(`{"chain": {"family": "inet", "table": "artex_egress", "name": "dns_redirect", "type": "nat", "hook": "output", "prio": 100}}`), "artex_egress")
	if d := strings.Join(Expect(c, nil, 1).Diff(moved), "; "); !strings.Contains(d, "dns_redirect present=false, expected true") {
		t.Fatalf("a moved redirect chain must be drift: %q", d)
	}
}

// TestParseStateDNSRate: the dynamic rate set is seen by presence, its
// elements (one per uid that queried) are not compared.
func TestParseStateDNSRate(t *testing.T) {
	doc := `{"nftables": [{"table": {"family": "inet", "name": "artex_egress"}},
{"set": {"family": "inet", "name": "dns_rate", "table": "artex_egress", "type": "uid", "flags": ["timeout", "dynamic"], "elem": [20001, 20002]}}]}`
	s, err := ParseState([]byte(doc), "artex_egress")
	if err != nil {
		t.Fatal(err)
	}
	if !s.DNSRate {
		t.Fatal("rate set not seen")
	}
	if _, counted := s.Sets["dns_rate"]; counted {
		t.Fatal("the rate set's elements must not be compared")
	}
	c := baseConfig()
	c.DNS = DNS{Mode: DNSRedirect, Stub4: ap("127.0.0.1:15353")}
	got := Expect(c, nil, 1)
	got.DNSRate = false
	if d := strings.Join(Expect(c, nil, 1).Diff(got), "; "); !strings.Contains(d, "set dns_rate present=false, expected true") {
		t.Fatalf("a missing rate set must be drift: %q", d)
	}
}

// TestExpectRuleCountsMatchRender: the watchdog's rule count per chain is
// the rendered one, with the P3c ct mark rule in output and the P3b rate
// limit and IPv6 refusal in policed, in every DNS mode and with audit.
func TestExpectRuleCountsMatchRender(t *testing.T) {
	tasks := []Task{{UID: 20001, Allow: []Allow{{Prefix: pfx("203.0.113.0/24")}}}}
	for name, mut := range map[string]func(*Config){
		"resolvers":   func(*Config) {},
		"redirect v4": func(c *Config) { c.DNS = DNS{Mode: DNSRedirect, Stub4: ap("127.0.0.1:15353")} },
		"redirect v4+v6": func(c *Config) {
			c.DNS = DNS{Mode: DNSRedirect, Stub4: ap("127.0.0.1:15353"), Stub6: ap("[::1]:15353")}
		},
		"redirect audit": func(c *Config) {
			c.DNS = DNS{Mode: DNSRedirect, Stub4: ap("127.0.0.1:15353")}
			c.Audit, c.LogPrefix = true, "artex-egress "
		},
		"resolvers relay": func(c *Config) { c.RelayUDP = []Relay{{Addr: ap("127.0.0.1:40000"), UID: 20001}} },
	} {
		c := baseConfig()
		mut(&c)
		rs, err := Render(c, tasks)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := Expect(c, tasks, 1)
		for chain, n := range want.Chains {
			got := 0
			for _, l := range chainBody(t, rs, chain) {
				if !strings.HasPrefix(l, "type ") {
					got++
				}
			}
			if got != n {
				t.Errorf("%s: chain %s renders %d rules, the watchdog expects %d", name, chain, got, n)
			}
		}
		for _, tk := range tasks {
			if body := chainBody(t, rs, taskChain(tk.UID)); len(body) == 0 || body[0] != fmt.Sprintf("ct state new ct mark set %d", tk.UID) {
				t.Errorf("%s: chain %s does not open with its ct mark: %q", name, taskChain(tk.UID), body)
			}
		}
		if c.DNS.Mode == DNSRedirect && !strings.Contains(strings.Join(chainBody(t, rs, "policed"), "\n"), "@dns_rate") {
			t.Errorf("%s: no rate limit in policed", name)
		}
	}
}
