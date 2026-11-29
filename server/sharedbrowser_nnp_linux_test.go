//go:build linux

package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// With the drop enabled, the shared browser starts through the drop shim (which
// sets no_new_privs), not with SysProcAttr.Credential.
func TestSharedBrowserCommandUsesDropShim(t *testing.T) {
	priv := ExecPrivilege{Enabled: true, UID: DefaultExecUID, GID: DefaultExecGID}
	c, err := sharedBrowserCommand(priv, "/opt/chrome/chrome", []string{"--headless=new", "--remote-debugging-pipe"})
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	if c.Path != self {
		t.Errorf("path = %q, want the server binary %q", c.Path, self)
	}
	want := []string{self, execDropArg, "10001", "10001", "--", "/opt/chrome/chrome", "--headless=new", "--remote-debugging-pipe"}
	if strings.Join(c.Args, " ") != strings.Join(want, " ") {
		t.Errorf("args = %q, want %q", c.Args, want)
	}
	if c.SysProcAttr != nil && c.SysProcAttr.Credential != nil {
		t.Error("credential set in the server: the browser would run without no_new_privs")
	}

	// Disabled: Chromium itself.
	c, err = sharedBrowserCommand(ExecPrivilege{}, "/opt/chrome/chrome", []string{"--headless=new"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Path != "/opt/chrome/chrome" || len(c.Args) != 2 {
		t.Errorf("disabled drop: path %q args %q", c.Path, c.Args)
	}
}

// fakeBrowser answers CDP over --remote-debugging-pipe (fd 3 in, fd 4 out,
// NUL-framed JSON): {} to every call, and its identity, no_new_privs flag, HOME
// and arguments to Probe.status.
const fakeBrowser = `#!/usr/bin/env python3
import json, os, sys
st = {}
for l in open("/proc/self/status"):
    k, _, v = l.partition(":")
    st[k] = v.strip()
r = os.fdopen(3, "rb", 0)
w = os.fdopen(4, "wb", 0)
buf = b""
while True:
    chunk = r.read(4096)
    if not chunk:
        break
    buf += chunk
    while b"\0" in buf:
        raw, buf = buf.split(b"\0", 1)
        msg = json.loads(raw)
        res = {}
        if msg.get("method") == "Probe.status":
            res = {"uid": st["Uid"].split()[0], "nnp": st["NoNewPrivs"], "home": os.environ.get("HOME", ""), "args": sys.argv[1:]}
        w.write(json.dumps({"id": msg["id"], "result": res}).encode() + b"\0")
`

// As root: the shared browser runs as the executor with NoNewPrivs 1, and the
// CDP pipe on fds 3 and 4 survives the shim's exec.
func TestSharedBrowserNoNewPrivsAsRoot(t *testing.T) {
	f := newExecRootFixture(t)
	if _, err := os.Stat("/usr/bin/env"); err != nil {
		t.Skip("needs /usr/bin/env")
	}
	binDir, err := os.MkdirTemp(f.tmp, "fake-browser-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(binDir, "chrome")
	if err := os.WriteFile(exe, []byte(fakeBrowser), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newSharedBrowser(ctx, sharedBrowserConfig{
		Executable: exe,
		ProfileDir: filepath.Join(f.data, sharedBrowserProfileDir),
		Priv:       f.priv,
	})
	defer b.Stop()
	callCtx, callCancel := context.WithTimeout(ctx, 30*time.Second)
	defer callCancel()
	if err := b.Ensure(callCtx, "task-1", f.priv, "", "", "test"); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	conn := b.conn
	b.mu.Unlock()
	raw, err := conn.Call(callCtx, "", "Probe.status", nil)
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		UID, NNP, Home string
		Args           []string
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if st.UID != "10001" || st.NNP != "1" || st.Home != f.home {
		t.Errorf("browser uid=%s nnp=%s home=%s, want uid=10001 nnp=1 home=%s", st.UID, st.NNP, st.Home, f.home)
	}
	if !strings.Contains(strings.Join(st.Args, " "), "--remote-debugging-pipe") {
		t.Errorf("browser args %q lack --remote-debugging-pipe", st.Args)
	}
}
