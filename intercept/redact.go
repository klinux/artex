package intercept

import (
	"bytes"
	"encoding/json"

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

// MentionsSensitiveTool reports whether b names a sensitive tool. It is used to
// decide whether a raw provider body (whose format is not ours to edit safely)
// must be replaced with a redaction marker rather than stored verbatim.
func MentionsSensitiveTool(b []byte) bool {
	for name := range sensitiveToolFields {
		if bytes.Contains(b, []byte(name)) {
			return true
		}
	}
	return false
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
	var wrapper map[string]json.RawMessage
	if json.Unmarshal(input, &wrapper) != nil {
		return red
	}
	wrapper["params"] = red
	out, err := json.Marshal(wrapper)
	if err != nil {
		return red
	}
	return out
}

// redactObjectFields blanks the named fields of a JSON object. ok is false when
// params is not a JSON object (the caller then fails closed).
func redactObjectFields(params []byte, fields []string) ([]byte, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(params, &m) != nil {
		return nil, false
	}
	placeholder, _ := json.Marshal(redactedPlaceholder)
	for _, f := range fields {
		if _, ok := m[f]; ok {
			m[f] = placeholder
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
	has := false
	for _, b := range m.Content {
		if b.Type == llm.BlockToolUse && IsSensitiveTool(b.Name) {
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
		if b.Type == llm.BlockToolUse && IsSensitiveTool(b.Name) {
			content[i].Input = RedactToolInput(b.Name, b.Input)
		}
	}
	m.Content = content
	return m
}
