package intercept

import (
	"encoding/json"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

// Redaction of secret tool-call arguments before they are persisted.
//
// A tool call's arguments are written verbatim to several durable places: the
// activity log, the worker trace, the gate's target requests, decided and
// pending interception rows with their audit, the JSONL transcript, and (when
// llm_record is on) the llm_records request/response bodies. For a tool that
// carries a secret in its arguments that would leave the secret in clear in all
// of them, even on an allowed call. These helpers blank the secret for the
// persisted copies; the tool handler still receives the original input in
// memory, so what runs never changes.

const redactedPlaceholder = "[redacted]"

// fullyRedactedInput is stored in place of a sensitive tool's input that could
// not be parsed, so unredactable input still never reaches a durable record.
var fullyRedactedInput = []byte(`{"redacted":"[sensitive tool input omitted]"}`)

// sensitiveToolFields names, per tool, the top-level JSON input fields whose
// values must never be persisted. register_client_cert carries a private key.
var sensitiveToolFields = map[string][]string{
	"register_client_cert": {"key_pem"},
}

// IsSensitiveTool reports whether toolName carries a secret in its arguments.
func IsSensitiveTool(toolName string) bool {
	_, ok := sensitiveToolFields[toolName]
	return ok
}

// effectiveToolName unwraps an ExecuteExtraTool block to the inner tool it runs,
// so a sensitive tool invoked through the wrapper is recognised.
func effectiveToolName(name string, input []byte) string {
	inner, _, _ := UnwrapExtraTool(name, input)
	return inner
}

// MessagesHaveSensitiveToolUse reports whether any message carries a tool_use
// block that invokes a sensitive tool (directly or through ExecuteExtraTool).
// It inspects the message structure, not raw text, so a tool schema that merely
// names the tool does not count. It fails closed on an ExecuteExtraTool wrapper
// whose inner call cannot be parsed: the inner tool is then unknown and might be
// sensitive, so the caller (raw-body suppression) must assume it is.
func MessagesHaveSensitiveToolUse(msgs []llm.Message) bool {
	for _, m := range msgs {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolUse && toolUseBlockSensitive(b) {
				return true
			}
		}
	}
	return false
}

// toolUseBlockSensitive reports whether a tool_use block invokes a sensitive
// tool, failing closed on a malformed ExecuteExtraTool wrapper.
func toolUseBlockSensitive(b llm.ContentBlock) bool {
	name, _, ok := UnwrapExtraTool(b.Name, b.Input)
	if b.Name == executeExtraTool && !ok {
		return true // malformed wrapper: unknown inner tool, fail closed
	}
	return IsSensitiveTool(name)
}

// RedactToolInput returns a copy of input with the sensitive fields of toolName
// blanked. It fails closed: for a sensitive tool whose input is not a parseable
// JSON object, it returns a fixed marker rather than the original bytes. A tool
// with no sensitive field, or a parseable object without one, is returned
// unchanged. The ExecuteExtraTool wrapper is unwrapped, redacted and rewrapped.
func RedactToolInput(toolName string, input []byte) []byte {
	name, params, wrapped := UnwrapExtraTool(toolName, input)
	fields := sensitiveToolFields[name]
	if len(fields) == 0 {
		return input
	}
	red, ok := redactObjectFields(params, fields)
	if !ok {
		red = fullyRedactedInput // fail closed
	}
	if !wrapped {
		return red
	}
	// Rebuild the wrapper with a canonical, redacted params and a canonical
	// tool_name, dropping any case-variant alias (e.g. a second "PARAMS"
	// carrying the original secret that encoding/json would still read).
	var wrapper map[string]json.RawMessage
	if json.Unmarshal(input, &wrapper) != nil {
		return red
	}
	clean := make(map[string]json.RawMessage, len(wrapper))
	for k, v := range wrapper {
		if strings.EqualFold(k, "params") || strings.EqualFold(k, "tool_name") {
			continue
		}
		clean[k] = v
	}
	tn, _ := json.Marshal(name)
	clean["tool_name"] = tn
	clean["params"] = red
	out, err := json.Marshal(clean)
	if err != nil {
		return red
	}
	return out
}

// redactObjectFields blanks the named fields of a JSON object, matching field
// names case-insensitively (encoding/json binds struct fields that way, so the
// handler would read KEY_PEM as key_pem) and covering every case variant and
// duplicate. ok is false when params is not a JSON object (the caller then
// fails closed).
func redactObjectFields(params []byte, fields []string) ([]byte, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(params, &m) != nil {
		return nil, false
	}
	placeholder, _ := json.Marshal(redactedPlaceholder)
	for k := range m {
		for _, f := range fields {
			if strings.EqualFold(k, f) {
				m[k] = placeholder
				break
			}
		}
	}
	out, err := json.Marshal(m)
	if err != nil {
		return nil, false
	}
	return out, true
}

// RedactLLMMessage returns a copy of m with the input of every sensitive
// tool_use block blanked. The original message is not modified. It is the
// redactor the transcript store and llm_records serialization apply before
// writing a message to disk.
func RedactLLMMessage(m llm.Message) llm.Message {
	sensitive := func(b llm.ContentBlock) bool {
		return b.Type == llm.BlockToolUse && IsSensitiveTool(effectiveToolName(b.Name, b.Input))
	}
	has := false
	for _, b := range m.Content {
		if sensitive(b) {
			has = true
			break
		}
	}
	if !has {
		return m
	}
	content := make([]llm.ContentBlock, len(m.Content))
	copy(content, m.Content)
	for i, b := range content {
		if sensitive(b) {
			content[i].Input = RedactToolInput(b.Name, b.Input)
		}
	}
	m.Content = content
	return m
}
