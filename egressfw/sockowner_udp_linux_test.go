//go:build linux

package egressfw

import (
	"errors"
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
)

func skipNoUDPDiag(t *testing.T) {
	t.Helper()
	if err := ProbeUDPSocketOwner(); err != nil {
		t.Skip("udp_diag unavailable:", err)
	}
}

func udpAP(c *net.UDPConn) netip.AddrPort {
	ap := c.LocalAddr().(*net.UDPAddr).AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// Our own sockets, unconnected, connected to the relay, and bound to the
// wildcard address, resolve to our uid; a port with no socket, a socket
// connected elsewhere and a closed socket do not resolve.
func TestUDPSocketOwnerSelf(t *testing.T) {
	skipNoUDPDiag(t)
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer relay.Close()
	r := udpAP(relay)
	me := uint32(os.Geteuid())

	unconnected, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer unconnected.Close()
	if uid, err := UDPSocketOwner(udpAP(unconnected), r); err != nil || uid != me {
		t.Fatalf("unconnected: %d %v", uid, err)
	}
	connected, err := net.DialUDP("udp4", nil, relay.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer connected.Close()
	if uid, err := UDPSocketOwner(udpAP(connected), r); err != nil || uid != me {
		t.Fatalf("connected: %d %v", uid, err)
	}
	wild, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	defer wild.Close()
	port := wild.LocalAddr().(*net.UDPAddr).Port
	if uid, err := UDPSocketOwner(netip.MustParseAddrPort("127.0.0.1:"+strconv.Itoa(port)), r); err != nil || uid != me {
		t.Fatalf("wildcard-bound: %d %v", uid, err)
	}
	other, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	elsewhere, err := net.DialUDP("udp4", nil, other.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer elsewhere.Close()
	other.Close()
	if uid, err := UDPSocketOwner(udpAP(elsewhere), r); err == nil {
		t.Fatalf("a socket connected elsewhere resolved to %d", uid)
	}
	gone, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	ap := udpAP(gone)
	gone.Close()
	if _, err := UDPSocketOwner(ap, r); !errors.Is(err, ErrNoSocket) {
		t.Fatalf("closed socket: %v", err)
	}
}

// TestUDPSocketOwnerHelper sends one datagram to the relay from a socket
// bound to ARTEX_UDPOWNER_BIND (or any port) and prints its source port.
func TestUDPSocketOwnerHelper(t *testing.T) {
	relay := os.Getenv("ARTEX_UDPOWNER_RELAY")
	if relay == "" {
		t.Skip("helper process only")
	}
	ra, _ := net.ResolveUDPAddr("udp4", relay)
	la := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	if b := os.Getenv("ARTEX_UDPOWNER_BIND"); b != "" {
		la.Port, _ = strconv.Atoi(b)
	}
	c, err := net.ListenUDP("udp4", la)
	if err != nil {
		fmt.Println("BIND", err)
		os.Exit(3)
	}
	_, _ = c.WriteToUDP([]byte(strconv.Itoa(os.Geteuid())), ra)
	fmt.Printf("PORT %d\n", c.LocalAddr().(*net.UDPAddr).Port)
	// Keep the socket open until the verdict.
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, _ := c.ReadFromUDP(buf)
	fmt.Println(string(buf[:n]))
	os.Exit(0)
}

// TestUDPSocketOwnerCrossUIDRoot: datagrams from sockets of two uids on the
// same address are told apart, and a uid that takes over a port another uid
// used is reported as itself. Run as root in a user namespace (see
// TestSocketOwnerCrossUIDRoot).
func TestUDPSocketOwnerCrossUIDRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (a user namespace with mapped sub-uids is enough)")
	}
	skipNoUDPDiag(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	run := func(uid uint32, bind int) (port int) {
		t.Helper()
		cmd := exec.Command(exe, "-test.run=^TestUDPSocketOwnerHelper$")
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/usr/bin:/bin", "ARTEX_UDPOWNER_RELAY=" + relay.LocalAddr().String()}
		if bind > 0 {
			cmd.Env = append(cmd.Env, "ARTEX_UDPOWNER_BIND="+strconv.Itoa(bind))
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Skipf("cannot run the helper as uid %d: %v", uid, err)
		}
		defer func() { _ = cmd.Wait() }()
		buf := make([]byte, 64)
		_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, from, err := relay.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("uid %d: no datagram: %v", uid, err)
		}
		if string(buf[:n]) != strconv.Itoa(int(uid)) {
			t.Fatalf("datagram %q from uid %d", buf[:n], uid)
		}
		got, err := UDPSocketOwner(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(from.Port)), udpAP(relay))
		verdict := fmt.Sprintf("OWNER %d ERR %v", got, err)
		_, _ = relay.WriteToUDP([]byte(verdict), from)
		line := make([]byte, 256)
		m, _ := out.Read(line)
		if err != nil || got != uid {
			t.Errorf("uid %d from port %d: %s (helper: %s)", uid, from.Port, verdict, strings.TrimSpace(string(line[:m])))
		}
		return from.Port
	}
	pa := run(20001, 0)
	run(20002, 0)
	// uid 20002 binds the port uid 20001 used (closed by now): the owner is
	// the new socket's, not the earlier one's.
	run(20002, pa)
}
