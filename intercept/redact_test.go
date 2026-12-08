package intercept

import (
	"encoding/json"
	"strings"
	"testing"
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

	// Tools without a sensitive field, non-object input, and a missing field
	// are returned unchanged.
	plain := []byte(`{"command":"nmap x"}`)
	if string(RedactToolInput("Bash", plain)) != string(plain) {
		t.Fatal("Bash input changed")
	}
	noField := []byte(`{"host":"h"}`)
	if string(RedactToolInput("register_client_cert", noField)) != string(noField) {
		t.Fatal("input without key_pem changed")
	}
	notObj := []byte(`"a string"`)
	if string(RedactToolInput("register_client_cert", notObj)) != string(notObj) {
		t.Fatal("non-object input changed")
	}
}
