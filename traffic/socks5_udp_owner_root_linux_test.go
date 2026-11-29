//go:build linux

package traffic

import (
	"bufio"
	"context"
	"fmt"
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
