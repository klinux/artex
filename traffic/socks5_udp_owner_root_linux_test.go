//go:build linux

package traffic

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/egressfw"
)

// kernelUDPAttributor attributes the control connection to a fixed task uid
// and answers UDP owners from the kernel (egressfw.UDPSocketOwner).
type kernelUDPAttributor struct{ fakeAttributor }

func (k *kernelUDPAttributor) UDPOwner(client, relay netip.AddrPort) (uint32, error) {
	return egressfw.UDPSocketOwner(client, relay)
}

// TestSOCKS5UDPOwnerHelper sends one SOCKS5 UDP datagram to the relay from a
// socket bound to ARTEX_UDP_BIND (0: any port) and reports whether a reply
// came back, and its source port.
func TestSOCKS5UDPOwnerHelper(t *testing.T) {
	relay := os.Getenv("ARTEX_UDP_RELAY")
	if relay == "" {
		t.Skip("helper process only")
	}
	ra, _ := net.ResolveUDPAddr("udp4", relay)
	dst, _ := net.ResolveUDPAddr("udp4", os.Getenv("ARTEX_UDP_DST"))
	port, _ := strconv.Atoi(os.Getenv("ARTEX_UDP_BIND"))
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		fmt.Println("BIND", err)
		os.Exit(3)
	}
	_, _ = c.WriteToUDP(makeClientUDPPacketIPv4(dst.IP, dst.Port, 0, []byte("uid"+strconv.Itoa(os.Geteuid()))), ra)
	_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	buf := make([]byte, 512)
	_, _, err = c.ReadFromUDP(buf)
	fmt.Printf("PORT %d REPLY %t\n", c.LocalAddr().(*net.UDPAddr).Port, err == nil)
	os.Exit(0)
}

// TestSOCKS5UDPOwnerCrossUIDRoot: with real uids on one address, only
// datagrams from sockets of the association's owner (20001) are relayed: a
// datagram of 20002 before the source is pinned, and one of 20002 from the
// very port 20001 used (after the source was pinned), are dropped. Run as
// root in a user namespace:
//
//	go test -c -o /tmp/x/traffic.test ./traffic
//	cd traffic && unshare -r --map-auto -n sh -c 'ip link set lo up; /tmp/x/traffic.test -test.run CrossUIDRoot -test.v'
func TestSOCKS5UDPOwnerCrossUIDRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (a user namespace with mapped sub-uids is enough)")
	}
	if err := egressfw.ProbeUDPSocketOwner(); err != nil {
		t.Skip("udp_diag unavailable:", err)
	}
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	echo, _ := startUDPEchoServer(t, "127.0.0.1:0")
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	ka := &kernelUDPAttributor{fakeAttributor{attr: taskAttr(8)}}
	ka.attr.UID = 20001
	tr.SetAttributor(ka)
	proxyAddr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0", EnableUDP: true,
		ResolveUDP4: func(_ context.Context, addr string) (*net.UDPAddr, error) { return net.ResolveUDPAddr("udp4", addr) }})
	if err != nil {
		t.Fatal(err)
	}
	ctrl, relay, rep := socks5UDPAssociate(t, proxyAddr, true, socks5AtypIPv4, "0.0.0.0", 0)
	if rep != socks5RepSuccess {
		t.Fatalf("rep 0x%02x", rep)
	}
	defer ctrl.Close()
	run := func(uid uint32, bind int) (port int, replied bool) {
		t.Helper()
		cmd := exec.Command(exe, "-test.run=^TestSOCKS5UDPOwnerHelper$")
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/usr/bin:/bin", "ARTEX_UDP_RELAY=" + relay.String(), "ARTEX_UDP_DST=" + echo.LocalAddr().String(),
			"ARTEX_UDP_BIND=" + strconv.Itoa(bind)}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Skipf("helper as uid %d: %v\n%s", uid, err, out)
		}
		sc := bufio.NewScanner(strings.NewReader(string(out)))
		for sc.Scan() {
			if _, err := fmt.Sscanf(sc.Text(), "PORT %d REPLY %t", &port, &replied); err == nil {
				return port, replied
			}
		}
		t.Fatalf("helper output %q", out)
		return 0, false
	}
	if _, replied := run(20002, 0); replied {
		t.Fatal("uid 20002 joined the association of uid 20001 (unpinned source)")
	}
	p, replied := run(20001, 0)
	if !replied {
		t.Fatal("the owner's datagram was not relayed")
	}
	if _, replied := run(20002, p); replied {
		t.Fatal("uid 20002 sending from the pinned source port joined the association")
	}
	if _, replied := run(20001, p); !replied {
		t.Fatal("the owner's datagram from the pinned port was not relayed")
	}
	_, evs := ka.snapshot()
	n := 0
	for _, e := range evs {
		if e.Kind == ConnSOCKSUDP && e.Attr.Class == OwnerUnattributed && e.Attr.UID == 20002 {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d refused datagrams reported, want 2: %+v", n, evs)
	}
}

// TestSOCKS5UDPOwnerHoldHelper binds 127.0.0.1:ARTEX_UDP_BIND with
// SO_REUSEADDR, prints "PORT n" (or "BIND err"), and on every "SEND" line
// of stdin sends one SOCKS5 UDP datagram to the relay and prints "REPLY
// true|false"; it keeps the socket until stdin closes.
func TestSOCKS5UDPOwnerHoldHelper(t *testing.T) {
	relay := os.Getenv("ARTEX_UDPHOLD_RELAY")
	if relay == "" {
		t.Skip("helper process only")
	}
	ra, _ := net.ResolveUDPAddr("udp4", relay)
	dst, _ := net.ResolveUDPAddr("udp4", os.Getenv("ARTEX_UDP_DST"))
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		if err := rc.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:"+os.Getenv("ARTEX_UDP_BIND"))
	if err != nil {
		fmt.Println("BIND", err)
		os.Exit(0)
	}
	c := pc.(*net.UDPConn)
	fmt.Printf("PORT %d\n", c.LocalAddr().(*net.UDPAddr).Port)
	sc := bufio.NewScanner(os.Stdin)
	buf := make([]byte, 512)
	for sc.Scan() {
		if sc.Text() != "SEND" {
			continue
		}
		_, _ = c.WriteToUDP(makeClientUDPPacketIPv4(dst.IP, dst.Port, 0, []byte("uid"+strconv.Itoa(os.Geteuid()))), ra)
		_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		_, _, err := c.ReadFromUDP(buf)
		fmt.Printf("REPLY %t\n", err == nil)
	}
	os.Exit(0)
}

// TestSOCKS5UDPOwnerSharedPortRoot (P3d): the association's owner (20001)
// sends from a port it shares with SO_REUSEADDR; while a socket of 20002 is
// bound to the same port at the same time, the owner's datagrams are not
// relayed (the sender cannot be proven) and the refusal is reported; alone
// on the port, the owner is relayed. Run as root in a user namespace (see
// TestSOCKS5UDPOwnerCrossUIDRoot).
func TestSOCKS5UDPOwnerSharedPortRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (a user namespace with mapped sub-uids is enough)")
	}
	if err := egressfw.ProbeUDPSocketOwner(); err != nil {
		t.Skip("udp_diag unavailable:", err)
	}
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profile{Name: "off"})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	echo, _ := startUDPEchoServer(t, "127.0.0.1:0")
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	ka := &kernelUDPAttributor{fakeAttributor{attr: taskAttr(8)}}
	ka.attr.UID = 20001
	tr.SetAttributor(ka)
	proxyAddr, err := tr.StartSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0", EnableUDP: true,
		ResolveUDP4: func(_ context.Context, addr string) (*net.UDPAddr, error) { return net.ResolveUDPAddr("udp4", addr) }})
	if err != nil {
		t.Fatal(err)
	}
	ctrl, relay, rep := socks5UDPAssociate(t, proxyAddr, true, socks5AtypIPv4, "0.0.0.0", 0)
	if rep != socks5RepSuccess {
		t.Fatalf("rep 0x%02x", rep)
	}
	defer ctrl.Close()

	type hold struct {
		stdin io.WriteCloser
		out   *bufio.Scanner
		cmd   *exec.Cmd
		port  int
	}
	start := func(uid uint32, bind int) *hold {
		t.Helper()
		cmd := exec.Command(exe, "-test.run=^TestSOCKS5UDPOwnerHoldHelper$")
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/usr/bin:/bin", "ARTEX_UDPHOLD_RELAY=" + relay.String(), "ARTEX_UDP_DST=" + echo.LocalAddr().String(),
			"ARTEX_UDP_BIND=" + strconv.Itoa(bind)}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		stdin, _ := cmd.StdinPipe()
		stdout, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Skipf("helper as uid %d: %v", uid, err)
		}
		h := &hold{stdin: stdin, out: bufio.NewScanner(stdout), cmd: cmd}
		t.Cleanup(func() { stdin.Close(); _ = cmd.Wait() })
		for h.out.Scan() {
			if _, err := fmt.Sscanf(h.out.Text(), "PORT %d", &h.port); err == nil {
				return h
			}
			t.Fatalf("uid %d helper: %s", uid, h.out.Text())
		}
		t.Fatalf("uid %d helper: no output", uid)
		return nil
	}
	send := func(h *hold) bool {
		t.Helper()
		_, _ = io.WriteString(h.stdin, "SEND\n")
		for h.out.Scan() {
			var replied bool
			if _, err := fmt.Sscanf(h.out.Text(), "REPLY %t", &replied); err == nil {
				return replied
			}
		}
		t.Fatal("helper gone")
		return false
	}
	owner := start(20001, 0)
	if !send(owner) {
		t.Fatal("the owner alone on its port was not relayed")
	}
	foreign := start(20002, owner.port)
	if send(owner) {
		t.Fatal("the owner's datagram was relayed while uid 20002 shares its port (SO_REUSEADDR)")
	}
	if send(foreign) {
		t.Fatal("uid 20002 sharing the pinned port was relayed")
	}
	foreign.stdin.Close()
	_ = foreign.cmd.Wait()
	if !send(owner) {
		t.Fatal("the owner alone again was not relayed")
	}
	_, evs := ka.snapshot()
	n := 0
	for _, e := range evs {
		if e.Kind == ConnSOCKSUDP && e.Attr.Class == OwnerUnknown && strings.Contains(e.Attr.Reason, egressfw.ErrAmbiguousSocket.Error()) {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d ambiguous datagrams reported, want 2: %+v", n, evs)
	}
}
