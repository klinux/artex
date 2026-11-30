//go:build linux

package egressfw

import (
	"bufio"
	"context"
	"errors"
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

// listenShared binds a UDP socket on network/addr with SO_REUSEADDR and/or
// SO_REUSEPORT set before the bind.
func listenShared(network, addr string, reuseAddr, reusePort bool) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		err := rc.Control(func(fd uintptr) {
			if reuseAddr {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}
			if serr == nil && reusePort {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, 0xf /* SO_REUSEPORT */, 1)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), network, addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// Sockets of one uid sharing a port (SO_REUSEADDR, SO_REUSEPORT, a wildcard
// and a specific bind, a dual-stack socket) still resolve to that uid; an
// IPv6-only socket on the port is no candidate for an IPv4 source.
func TestUDPSocketOwnerSharedPortSameUID(t *testing.T) {
	skipNoUDPDiag(t)
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer relay.Close()
	r := udpAP(relay)
	me := uint32(os.Geteuid())
	for _, c := range []struct {
		name                 string
		network2, addr2      string
		reuseAddr, reusePort bool
	}{
		{"SO_REUSEADDR", "udp4", "127.0.0.1", true, false},
		{"SO_REUSEPORT", "udp4", "127.0.0.1", false, true},
		{"wildcard", "udp4", "0.0.0.0", true, false},
		{"dual-stack", "udp", "[::]", true, false},
	} {
		a, err := listenShared("udp4", "127.0.0.1:0", c.reuseAddr, c.reusePort)
		if err != nil {
			t.Fatal(c.name, err)
		}
		ap := udpAP(a)
		b, err := listenShared(c.network2, c.addr2+":"+strconv.Itoa(int(ap.Port())), c.reuseAddr, c.reusePort)
		if err != nil {
			a.Close()
			t.Fatalf("%s: second bind: %v", c.name, err)
		}
		if uid, err := UDPSocketOwner(ap, r); err != nil || uid != me {
			t.Errorf("%s: %d %v", c.name, uid, err)
		}
		a.Close()
		b.Close()
	}
	// IPv4 socket and an IPv6-only socket on [::] of the same port (no
	// sharing option needed): only the IPv4 one is a candidate.
	a, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer a.Close()
	b, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified, Port: int(udpAP(a).Port())})
	if err != nil {
		t.Skip("no IPv6:", err)
	}
	defer b.Close()
	if uid, err := UDPSocketOwner(udpAP(a), r); err != nil || uid != me {
		t.Errorf("IPv4 beside IPv6-only: %d %v", uid, err)
	}
	// An IPv6 source resolves among the IPv6 sockets.
	if uid, err := UDPSocketOwner(netip.MustParseAddrPort("[::1]:"+strconv.Itoa(int(udpAP(a).Port()))), netip.MustParseAddrPort("[::1]:1")); err != nil || uid != me {
		t.Errorf("IPv6 source: %d %v", uid, err)
	}
}

func BenchmarkUDPSocketOwner(b *testing.B) {
	if err := ProbeUDPSocketOwner(); err != nil {
		b.Skip(err)
	}
	relay, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer relay.Close()
	cl, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer cl.Close()
	c, r := udpAP(cl), udpAP(relay)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := UDPSocketOwner(c, r); err != nil {
			b.Fatal(err)
		}
	}
}

// TestUDPSocketOwnerHoldHelper binds ARTEX_UDPHOLD_NET/ADDR with the sharing
// options of ARTEX_UDPHOLD_OPTS ("addr", "port"), prints "PORT n" (or "BIND
// err"), sends one datagram to ARTEX_UDPHOLD_RELAY on every "SEND" line of
// stdin and keeps the socket until stdin closes.
func TestUDPSocketOwnerHoldHelper(t *testing.T) {
	relay := os.Getenv("ARTEX_UDPHOLD_RELAY")
	if relay == "" {
		t.Skip("helper process only")
	}
	opts := os.Getenv("ARTEX_UDPHOLD_OPTS")
	c, err := listenShared(os.Getenv("ARTEX_UDPHOLD_NET"), os.Getenv("ARTEX_UDPHOLD_ADDR"), strings.Contains(opts, "addr"), strings.Contains(opts, "port"))
	if err != nil {
		fmt.Println("BIND", err)
		os.Exit(0)
	}
	fmt.Printf("PORT %d\n", c.LocalAddr().(*net.UDPAddr).Port)
	ra, _ := net.ResolveUDPAddr("udp4", relay)
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if sc.Text() == "SEND" {
			_, err := c.WriteTo([]byte(strconv.Itoa(os.Geteuid())), ra)
			fmt.Println("SENT", err)
		}
	}
	os.Exit(0)
}

// holder is a socket of another uid held open by TestUDPSocketOwnerHoldHelper.
type holder struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bufio.Scanner
	port  int    // bound port, 0 when the bind failed
	bind  string // the bind error
}

func startHolder(t *testing.T, exe string, uid uint32, relay, network, addr, opts string) *holder {
	t.Helper()
	cmd := exec.Command(exe, "-test.run=^TestUDPSocketOwnerHoldHelper$")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "ARTEX_UDPHOLD_RELAY=" + relay, "ARTEX_UDPHOLD_NET=" + network,
		"ARTEX_UDPHOLD_ADDR=" + addr, "ARTEX_UDPHOLD_OPTS=" + opts}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot run the helper as uid %d: %v", uid, err)
	}
	h := &holder{cmd: cmd, stdin: stdin, out: bufio.NewScanner(stdout)}
	t.Cleanup(h.close)
	for h.out.Scan() {
		line := h.out.Text()
		if _, err := fmt.Sscanf(line, "PORT %d", &h.port); err == nil {
			return h
		}
		if strings.HasPrefix(line, "BIND ") {
			h.bind = strings.TrimPrefix(line, "BIND ")
			return h
		}
	}
	t.Fatalf("uid %d helper: no PORT line", uid)
	return nil
}

func (h *holder) send(t *testing.T) {
	t.Helper()
	if _, err := io.WriteString(h.stdin, "SEND\n"); err != nil {
		t.Fatal(err)
	}
	for h.out.Scan() {
		if line := h.out.Text(); strings.HasPrefix(line, "SENT ") {
			if line != "SENT <nil>" {
				t.Fatal(line)
			}
			return
		}
	}
	t.Fatal("helper gone")
}

func (h *holder) close() {
	if h.stdin != nil {
		h.stdin.Close()
		_ = h.cmd.Wait()
		h.stdin = nil
	}
}

// TestUDPSocketOwnerSharedPortCrossUIDRoot (P3d): sockets of two uids bound
// to one source port at the same time, shared with SO_REUSEADDR,
// SO_REUSEPORT or both, on the same address, the wildcard or a dual-stack
// [::]: a datagram from that port is refused (ErrAmbiguousSocket) whichever
// of them sent it; once the other uid's socket is closed the single owner
// resolves again; two sockets of one uid resolve to it. SO_REUSEPORT alone
// is refused by the kernel across uids (port hijacking protection); the test
// records that. Run as root in a user namespace:
//
//	go test -c -o /tmp/x/egressfw.test ./egressfw
//	cd egressfw && unshare -r --map-auto -n sh -c 'ip link set lo up; /tmp/x/egressfw.test -test.run Root -test.v'
func TestUDPSocketOwnerSharedPortCrossUIDRoot(t *testing.T) {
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
	ra := relay.LocalAddr().String()
	// verdict reads the datagram h sent and looks its source up.
	verdict := func(h *holder) (uint32, error) {
		t.Helper()
		h.send(t)
		buf := make([]byte, 64)
		_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, from, err := relay.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("no datagram: %v", err)
		}
		if from.Port != h.port {
			t.Fatalf("datagram from port %d, want %d", from.Port, h.port)
		}
		return UDPSocketOwner(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(from.Port)), udpAP(relay))
	}
	const owner, foreign = 20001, 20002
	shared := 0
	for _, opts := range []string{"addr", "port", "addr,port"} {
		for _, other := range []struct{ network, addr string }{
			{"udp4", "127.0.0.1"}, {"udp4", "0.0.0.0"}, {"udp", "[::]"},
		} {
			name := opts + "/" + other.addr
			o := startHolder(t, exe, owner, ra, "udp4", "127.0.0.1:0", opts)
			if o.port == 0 {
				t.Fatalf("%s: owner bind: %s", name, o.bind)
			}
			if uid, err := verdict(o); err != nil || uid != owner {
				t.Fatalf("%s: single owner: %d %v", name, uid, err)
			}
			f := startHolder(t, exe, foreign, ra, other.network, other.addr+":"+strconv.Itoa(o.port), opts)
			if f.port == 0 {
				if opts != "port" {
					t.Fatalf("%s: the kernel refused the shared bind: %s", name, f.bind)
				}
				t.Logf("%s: the kernel refused the cross-uid bind (%s)", name, f.bind)
			} else {
				shared++
				f.port = o.port
				for who, h := range map[string]*holder{"owner": o, "foreign": f} {
					if uid, err := verdict(h); !errors.Is(err, ErrAmbiguousSocket) {
						t.Errorf("%s: datagram of the %s on a port shared by two uids: uid %d, %v", name, who, uid, err)
					}
				}
				f.close()
			}
			if uid, err := verdict(o); err != nil || uid != owner {
				t.Errorf("%s: owner alone again: %d %v", name, uid, err)
			}
			o.close()
		}
	}
	if shared < 6 {
		t.Errorf("only %d shared-port layouts could be set up, want at least 6", shared)
	}
	// Two sockets of the owner on one port: the owner.
	o := startHolder(t, exe, owner, ra, "udp4", "127.0.0.1:0", "addr")
	o2 := startHolder(t, exe, owner, ra, "udp4", "127.0.0.1:"+strconv.Itoa(o.port), "addr")
	if o2.port == 0 {
		t.Fatal(o2.bind)
	}
	if uid, err := verdict(o); err != nil || uid != owner {
		t.Errorf("two sockets of the owner: %d %v", uid, err)
	}
}

// TestSourceOwnerSelf: the kernel attributes this process's own sockets by
// their source port, whatever they are connected to (UDP and TCP).
func TestSourceOwnerSelf(t *testing.T) {
	skipNoUDPDiag(t)
	me := uint32(os.Geteuid())
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer peer.Close()
	u, err := net.DialUDP("udp4", nil, peer.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if uid, err := SourceOwner("udp", udpAP(u)); err != nil || uid != me {
		t.Fatalf("udp: %d %v", uid, err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if uid, err := SourceOwner("tcp", c.LocalAddr().(*net.TCPAddr).AddrPort()); err != nil || uid != me {
		t.Fatalf("tcp: %d %v", uid, err)
	}
}
