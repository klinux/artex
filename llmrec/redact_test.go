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

// A raw provider body carrying a sensitive tool call is replaced with a marker;
// an ordinary body is stored unchanged.
func TestRedactRawBody(t *testing.T) {
	raw := `{"content":[{"type":"tool_use","name":"register_client_cert","input":{"key_pem":"RAW-SECRET"}}]}`
	if got := redactRawBody(raw); got != redactRawBodyMarker {
		t.Fatalf("sensitive raw body not redacted: %q", got)
	}
	plain := `{"content":[{"type":"text","text":"hello"}]}`
	if got := redactRawBody(plain); got != plain {
		t.Fatalf("ordinary raw body changed: %q", got)
	}
	if got := redactRawBody(""); got != "" {
		t.Fatalf("empty body changed: %q", got)
	}
}
