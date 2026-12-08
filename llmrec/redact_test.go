package llmrec

import (
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/klinux/artex/intercept"
)

// serializeRequest blanks a client-certificate key carried in the message
// history, so the recorded request body never holds it.
func TestSerializeRequestRedactsClientCertKey(t *testing.T) {
	r := &Recorder{}
	req := llm.CompletionRequest{
		Messages: []llm.Message{
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				{Type: llm.BlockToolUse, Name: "register_client_cert",
					Input: []byte(`{"host":"h.example","key_pem":"-----BEGIN EC PRIVATE KEY-----\nHIST-SECRET\n"}`)},
			}},
		},
		MaxTokens: 10,
	}
	body := r.serializeRequest(req)
	if strings.Contains(body, "HIST-SECRET") || strings.Contains(body, "PRIVATE KEY") {
		t.Fatalf("request body holds the key: %s", body)
	}
	if !strings.Contains(body, "register_client_cert") || !strings.Contains(body, "h.example") {
		t.Fatalf("request body lost the non-secret content: %s", body)
	}
}

// redactRawBody replaces a body wholesale only when the caller marks the call
// sensitive; an ordinary body (including one that merely lists the tool in a
// schema) is kept.
func TestRedactRawBody(t *testing.T) {
	raw := `{"content":[{"type":"tool_use","name":"register_client_cert","input":{"key_pem":"RAW-SECRET"}}]}`
	if got := redactRawBody(raw, true); got != redactRawBodyMarker {
		t.Fatalf("sensitive raw body not redacted: %q", got)
	}
	// Same body, but the caller determined (structurally) that the call does not
	// actually invoke the tool — e.g. the name only appears in a tool schema.
	if got := redactRawBody(raw, false); got != raw {
		t.Fatalf("raw body redacted on a false positive: %q", got)
	}
	if got := redactRawBody("", true); got != "" {
		t.Fatalf("empty body changed: %q", got)
	}
}

// The streaming detection reassembles the response: a sensitive tool invoked
// through ExecuteExtraTool — whose inner name and key arrive only in later
// tool_input deltas — is still recognised, so the raw response is suppressed.
func TestStreamDetectsWrappedSensitiveToolUse(t *testing.T) {
	acc := llm.NewAccumulator()
	for _, ev := range []llm.StreamEvent{
		{Type: llm.SEToolUseStart, ToolID: "t1", ToolName: "ExecuteExtraTool"},
		{Type: llm.SEToolInputJSON, Text: `{"tool_name":"register_client_cert",`},
		{Type: llm.SEToolInputJSON, Text: `"params":{"host":"h","key_pem":"STREAM-SECRET"}}`},
		{Type: llm.SEMessageStop},
	} {
		acc.Add(ev)
	}
	msg := acc.Message()
	if strings.Contains(string(msg.Content[0].Input), "STREAM-SECRET") == false {
		t.Fatal("precondition: the reassembled wrapper should carry the key")
	}
	if !intercept.MessagesHaveSensitiveToolUse([]llm.Message{msg}) {
		t.Fatal("wrapped sensitive tool use not detected in the reassembled response")
	}
}

// A malformed wrapper (its params never complete to valid JSON) is treated as
// sensitive: the inner tool is unknown, so the raw response is suppressed.
func TestStreamFailsClosedOnMalformedWrapper(t *testing.T) {
	acc := llm.NewAccumulator()
	for _, ev := range []llm.StreamEvent{
		{Type: llm.SEToolUseStart, ToolID: "t1", ToolName: "ExecuteExtraTool"},
		{Type: llm.SEToolInputJSON, Text: `{"tool_name":"regi`}, // truncated
		{Type: llm.SEMessageStop},
	} {
		acc.Add(ev)
	}
	if !intercept.MessagesHaveSensitiveToolUse([]llm.Message{acc.Message()}) {
		t.Fatal("malformed wrapper should fail closed (treated as sensitive)")
	}
}
