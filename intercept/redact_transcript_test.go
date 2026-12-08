package intercept_test

import (
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/klinux/artex/intercept"
)

// End to end: with the redactor installed the way the server installs it, a
// register_client_cert tool call written to a transcript never leaves the
// private key in the JSONL file.
func TestTranscriptRedactsClientCertKey(t *testing.T) {
	transcript.SetRedactor(intercept.RedactLLMMessage)
	t.Cleanup(func() { transcript.SetRedactor(nil) })

	dir := t.TempDir()
	store := transcript.NewStore(dir)
	w := store.NewWriter("sess-redact", "")
	w.RecordMessage(llm.Message{
		Role: llm.RoleAssistant,
		Content: []llm.ContentBlock{
			{Type: llm.BlockText, Text: "registering the client certificate"},
			{Type: llm.BlockToolUse, ID: "tu1", Name: "register_client_cert",
				Input: []byte(`{"host":"api.target.example","cert_pem":"-----BEGIN CERTIFICATE-----","key_pem":"-----BEGIN EC PRIVATE KEY-----\nSUPER-SECRET-KEY\n-----END EC PRIVATE KEY-----"}`)},
		},
	}, llm.Usage{})
	if err := w.Err(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(store.MainPath("sess-redact"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if strings.Contains(s, "SUPER-SECRET-KEY") || strings.Contains(s, "PRIVATE KEY") {
		t.Fatalf("the transcript holds the private key:\n%s", s)
	}
	// The call is still recorded (host and tool name survive) — only the key is gone.
	if !strings.Contains(s, "register_client_cert") || !strings.Contains(s, "api.target.example") {
		t.Fatalf("the transcript lost the call itself:\n%s", s)
	}
}
