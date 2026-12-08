package intercept

import "encoding/json"

// Redaction of secret tool-call arguments before they are persisted.
//
// A tool call's input is written verbatim to several durable places: the
// activity log, the worker trace, the gate's target requests, and decided and
// pending interception rows with their audit. For a tool that carries a secret
// in its arguments that would leave the secret in clear in all of them, even
// on an allowed call. RedactToolInput blanks those fields for the persisted
// copy; the tool handler still receives the original input in memory.

const redactedPlaceholder = "[redacted]"

// sensitiveToolFields names, per tool, the top-level JSON input fields whose
// values must never be persisted. register_client_cert carries a private key.
var sensitiveToolFields = map[string][]string{
	"register_client_cert": {"key_pem"},
}

// RedactToolInput returns a copy of input with the sensitive fields of toolName
// blanked. It returns input unchanged when the tool has no sensitive field, the
// input is not a JSON object, or no sensitive field is present. The
// ExecuteExtraTool wrapper is unwrapped, redacted and rewrapped, so a secret
// tool called through it is covered too.
func RedactToolInput(toolName string, input []byte) []byte {
	name, params, wrapped := UnwrapExtraTool(toolName, input)
	fields := sensitiveToolFields[name]
	if len(fields) == 0 {
		return input
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(params, &m) != nil {
		return input
	}
	placeholder, _ := json.Marshal(redactedPlaceholder)
	changed := false
	for _, f := range fields {
		if _, ok := m[f]; ok {
			m[f] = placeholder
			changed = true
		}
	}
	if !changed {
		return input
	}
	red, err := json.Marshal(m)
	if err != nil {
		return input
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
