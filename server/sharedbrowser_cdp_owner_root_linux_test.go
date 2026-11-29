package server

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/Autumn-27/artex/egressfw"
)

// The CDP proxy's owner check with the kernel's answer: the browser's uid and
// root are served, another task's uid holding the same token is refused.
func TestCDPProxyOwnerCheckRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (a user namespace with mapped sub-uids is enough)")
	}
	if err := egressfw.ProbeSocketOwner(); err != nil {
		t.Skip("sock_diag unavailable:", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl not found")
	}
	b := echoCDPBrowser(t, sharedBrowserConfig{SocketOwner: egressfw.SocketOwner})
	b.priv = ExecPrivilege{Enabled: true, UID: 23300, GID: 23300}
	ep, _, err := b.IssueMCPEndpoint("t1/i1")
	if err != nil {
		t.Fatal(err)
	}
	defer b.cdpProxy.Close()
	version := strings.Replace(strings.Replace(ep, "ws://", "http://", 1), "/devtools/browser", "/json/version", 1)
	status := func(uid uint32) string {
		c := exec.Command(curl, "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5", version)
		c.Dir = "/"
		c.Env = []string{"PATH=/usr/bin:/bin"}
		if uid != 0 {
			c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		}
		out, err := c.Output()
		if err != nil {
			t.Fatalf("curl as uid %d: %v %s", uid, err, out)
		}
		return string(out)
	}
	for uid, want := range map[uint32]string{23300: "200", 0: "200", 23301: "403", DefaultExecUID: "403"} {
		if got := status(uid); got != want {
			t.Errorf("uid %d: HTTP %s, want %s", uid, got, want)
		}
	}
}
