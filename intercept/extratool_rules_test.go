package intercept

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func extraCall(tool string, params any) []byte {
	b, _ := json.Marshal(map[string]any{"tool_name": tool, "params": params})
	return b
}

// Rules written against the inner tool of an ExecuteExtraTool call apply when
// the tool is dispatched through the wrapper; wrapper rules keep matching.
func TestRulesMatchInnerToolOfExecuteExtraTool(t *testing.T) {
	rule := func(id int64, target, typ, pattern, action string) db.InterceptRule {
		return db.InterceptRule{ID: id, Name: "r", Enabled: true, Priority: 100 - int(id),
			MatchTarget: target, MatchType: typ, Pattern: pattern, Action: action}
	}
	cases := []struct {
		name   string
		rule   db.InterceptRule
		input  []byte
		action string
	}{
		{"deny by inner tool name", rule(1, "tool_name", "string", "mcp__db__drop", "deny"),
			extraCall("mcp__db__drop", map[string]string{"table": "users"}), "deny"},
		{"ask by inner tool name regex", rule(1, "tool_name", "regex", `^mcp__fs__`, "ask"),
			extraCall("mcp__fs__write", map[string]string{"path": "/x"}), "ask"},
		{"allow by inner tool name", rule(1, "tool_name", "string", "mcp__recon__whois", "allow"),
			extraCall("mcp__recon__whois", map[string]string{"q": "x"}), "allow"},
		{"deny by inner input regex", rule(1, "tool_input", "regex", `^\{"command":"rm`, "deny"),
			extraCall("Bash", map[string]string{"command": "rm -rf /tmp/x"}), "deny"},
		{"argv deny on inner Bash", rule(1, "tool_input", "argv", `["nmap"]`, "deny"),
			extraCall("Bash", map[string]string{"command": "echo a && nmap -p 80 x"}), "deny"},
		{"argv allow on inner Bash", rule(1, "tool_input", "argv", `["nmap"]`, "allow"),
			extraCall("Bash", map[string]string{"command": "nmap -p 80 x"}), "allow"},
		{"wrapper rule still matches", rule(1, "tool_name", "string", "ExecuteExtraTool", "ask"),
			extraCall("mcp__x__y", map[string]string{}), "ask"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ic := New(nil)
			ic.SetRulesForTest([]db.InterceptRule{c.rule})
			dec, ok := ic.Match(executeExtraTool, c.input)
			if !ok || dec.Action != c.action {
				t.Fatalf("got %+v ok=%v, want %s", dec, ok, c.action)
			}
		})
	}
	// A different inner tool does not match.
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{rule(1, "tool_name", "string", "mcp__db__drop", "deny")})
	if dec, ok := ic.Match(executeExtraTool, extraCall("mcp__db__list", map[string]string{})); ok {
		t.Fatalf("unrelated inner tool matched: %+v", dec)
	}
	// A wrapper that names itself is not unwrapped.
	if _, _, ok := UnwrapExtraTool(executeExtraTool, extraCall(executeExtraTool, map[string]string{})); ok {
		t.Fatal("self-wrapped call unwrapped")
	}
}

// The built-in persistence approval and built-in deny rules apply to the inner
// tool of an ExecuteExtraTool call too.
func TestPersistenceAndBuiltinThroughExecuteExtraTool(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{builtinAsk(true)})
	if !IsPersistenceCall(executeExtraTool, extraCall("create_custom_tool", map[string]string{"key": "x"})) {
		t.Fatal("wrapped persistence tool not recognised")
	}
	dec, ok := ic.MatchPersistence(executeExtraTool, extraCall("create_custom_tool", map[string]string{"key": "x"}))
	if !ok || dec.Action != "ask" {
		t.Fatalf("wrapped persistence call: %+v ok=%v, want ask", dec, ok)
	}

	ic.SetRulesForTest([]db.InterceptRule{{ID: 5, Name: "[built-in] deny rm", Enabled: true, Priority: 100,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: `rm -rf`, Action: "deny"}})
	if dec, ok := ic.MatchBuiltin(executeExtraTool, extraCall("Bash", map[string]string{"command": "rm -rf /"})); !ok || dec.Action != "deny" {
		t.Fatalf("wrapped builtin deny: %+v ok=%v", dec, ok)
	}
	if !ic.IsCallEnabled(executeExtraTool, extraCall("mcp__x", map[string]string{})) || ic.IsCallEnabled("Read", nil) {
		t.Fatal("IsCallEnabled")
	}
}
