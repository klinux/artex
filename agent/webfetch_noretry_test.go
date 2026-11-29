package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// WebFetch never retries without the proxy, gate on or off: with a proxy that
// refuses connections the origin is never reached and the call reports the
// failure. A direct retry would leave without the recording proxy.
func TestWebFetchNeverRetriesWithoutProxy(t *testing.T) {
	pinNoiseOff(t)
	addr, _, hits := listener(t, "direct-reached")
	ctx := context.Background() // no target scope: the gate is off
	tools := withWebFetch(ctx, nil, "http://127.0.0.1:1", "")
	res, err := tools[0].Call(ctx, json.RawMessage(fetchInputJSON("http://"+addr+"/")), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if out := res.Flatten(); !res.IsError || strings.Contains(out, "direct-reached") || hits.Load() != 0 {
		t.Fatalf("error=%v hits=%d out=%q, want a proxy failure and no direct retry", res.IsError, hits.Load(), out)
	}
}
