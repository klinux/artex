package intercept

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestRedactToolInput(t *testing.T) {
	// register_client_cert: key_pem blanked, the rest kept.
	in := []byte(`{"host":"h.example","cert_pem":"-----BEGIN CERTIFICATE-----","key_pem":"-----BEGIN PRIVATE KEY-----\nSECRET\n","note":"n"}`)
	out := RedactToolInput("register_client_cert", in)
	if strings.Contains(string(out), "SECRET") || strings.Contains(string(out), "PRIVATE KEY") {
		t.Fatalf("key not redacted: %s", out)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("redacted output is not JSON: %v", err)
	}
	if m["host"] != "h.example" || m["cert_pem"] != "-----BEGIN CERTIFICATE-----" || m["note"] != "n" {
		t.Fatalf("non-secret fields changed: %v", m)
	}
	if m["key_pem"] != redactedPlaceholder {
		t.Fatalf("key_pem = %v, want placeholder", m["key_pem"])
	}

	// Through the ExecuteExtraTool wrapper.
	wrapped := []byte(`{"tool_name":"register_client_cert","params":{"host":"h","key_pem":"SECRET"}}`)
	wout := RedactToolInput(executeExtraTool, wrapped)
	if strings.Contains(string(wout), "SECRET") {
		t.Fatalf("wrapped key not redacted: %s", wout)
	}
	name, params, ok := UnwrapExtraTool(executeExtraTool, wout)
	if !ok || name != "register_client_cert" || !strings.Contains(string(params), `"host":"h"`) {
		t.Fatalf("wrapper not preserved: %s", wout)
	}

	// A non-sensitive tool and a sensitive object without the field are unchanged.
	plain := []byte(`{"command":"nmap x"}`)
	if string(RedactToolInput("Bash", plain)) != string(plain) {
		t.Fatal("Bash input changed")
	}
	noField := []byte(`{"host":"h"}`)
	if string(RedactToolInput("register_client_cert", noField)) != string(noField) {
		t.Fatal("input without key_pem changed")
	}
}

// A sensitive tool whose input cannot be parsed as an object is redacted
// wholesale (fail closed), never returned in the clear.
func TestRedactToolInputFailsClosed(t *testing.T) {
	for _, bad := range []string{`"a string"`, `[1,2,3]`, `not json`, `{"key_pem":"SECRET"`} {
		out := RedactToolInput("register_client_cert", []byte(bad))
		if strings.Contains(string(out), "SECRET") || string(out) == bad {
			t.Fatalf("unparseable sensitive input not failed closed: %q -> %q", bad, out)
		}
	}
	// A non-sensitive tool with the same bad input is left alone.
	if got := RedactToolInput("Bash", []byte(`not json`)); string(got) != "not json" {
		t.Fatalf("non-sensitive bad input changed: %q", got)
	}
}

func TestMentionsSensitiveTool(t *testing.T) {
	if !MentionsSensitiveTool([]byte(`{"name":"register_client_cert","input":{}}`)) {
		t.Fatal("sensitive tool not detected")
	}
	if MentionsSensitiveTool([]byte(`{"name":"Bash"}`)) {
		t.Fatal("false positive")
	}
}

func TestRedactLLMMessage(t *testing.T) {
	orig := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockText, Text: "registering"},
		{Type: llm.BlockToolUse, Name: "register_client_cert", Input: []byte(`{"host":"h","key_pem":"SECRET"}`)},
		{Type: llm.BlockToolUse, Name: "Bash", Input: []byte(`{"command":"ls"}`)},
	}}
	red := RedactLLMMessage(orig)
	// The original is not mutated.
	if !strings.Contains(string(orig.Content[1].Input), "SECRET") {
		t.Fatal("original message was mutated")
	}
	// The copy has the key blanked and leaves the other block alone.
	if strings.Contains(string(red.Content[1].Input), "SECRET") {
		t.Fatalf("key not redacted in copy: %s", red.Content[1].Input)
	}
	if string(red.Content[2].Input) != `{"command":"ls"}` {
		t.Fatalf("non-sensitive tool block changed: %s", red.Content[2].Input)
	}
	// A message without a sensitive tool is returned as-is.
	plain := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "hi"}}}
	if RedactLLMMessage(plain).Content[0].Text != "hi" {
		t.Fatal("plain message changed")
	}
}
