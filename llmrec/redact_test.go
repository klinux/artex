package llmrec

import (
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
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
