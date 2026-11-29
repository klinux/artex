//go:build linux

package server

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// With the drop enabled, a custom script tool starts through the drop shim
// (which sets no_new_privs), not with SysProcAttr.Credential, and the shim is
// told to keep the session env and the TOOL_<NAME> parameters.
func TestCustomToolCommandUsesDropShim(t *testing.T) {
	priv := ExecPrivilege{Enabled: true, UID: DefaultExecUID, GID: DefaultExecGID}
	c, err := customToolCommand(context.Background(), priv, "python3", "/scripts/t.py",
		[]string{"HTTPS_PROXY=http://p", "PROBE=x"}, map[string]any{"target": "a.example", "obj": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	if c.Path != self {
		t.Errorf("path = %q, want the server binary %q", c.Path, self)
	}
	want := []string{self, execDropArg, "10001", "10001", "--", "python3", "/scripts/t.py"}
	if strings.Join(c.Args, " ") != strings.Join(want, " ") {
		t.Errorf("args = %q, want %q", c.Args, want)
	}
	if c.SysProcAttr != nil && c.SysProcAttr.Credential != nil {
		t.Error("credential set in the server: the child would run without no_new_privs")
	}
	env := strings.Join(c.Env, "\n")
	for _, w := range []string{"PROBE=x", "TOOL_TARGET=a.example", envExecKeep + "=HTTPS_PROXY,PROBE,TOOL_TARGET"} {
		if !strings.Contains(env, w) {
			t.Errorf("env lacks %q:\n%s", w, env)
		}
	}

	// Disabled: the interpreter itself, no keep list.
	c, err = customToolCommand(context.Background(), ExecPrivilege{}, "python3", "/scripts/t.py", []string{"PROBE=x"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Args[0] != "python3" || len(c.Args) != 2 || strings.Contains(strings.Join(c.Env, "\n"), envExecKeep+"=") {
		t.Errorf("disabled drop: args %q, env keep list present: %v", c.Args, strings.Contains(strings.Join(c.Env, "\n"), envExecKeep))
	}
}

// As root: the script runs as the executor with NoNewPrivs 1, and still sees
// its session env and parameters after the shim rebuilt the environment.
func TestCustomToolNoNewPrivsAsRoot(t *testing.T) {
	f := newExecRootFixture(t)
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is needed for the custom-tool path: %v", err)
	}
	code := `import os
print("uid=%d" % os.getuid())
print([l for l in open("/proc/self/status") if l.startswith("NoNewPrivs")][0].strip())
print("probe=" + os.environ.get("PROBE", "") + " param=" + os.environ.get("TOOL_N", ""))`
	out, err := execPython(context.Background(), py, "nnp", code, map[string]any{"n": "7"}, f.work, []string{"PROBE=kept"}, 30*time.Second, f.priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"uid=10001", "NoNewPrivs:\t1", "probe=kept param=7"} {
		if !strings.Contains(out, w) {
			t.Errorf("want %q in:\n%s", w, out)
		}
	}
}
