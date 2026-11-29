//go:build linux

package egressfw

import (
	"bufio"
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

// pair opens a loopback connection on network ("tcp4" or "tcp6") and returns
// the accepted end and the client end.
func pair(t *testing.T, network, addr string) (srv, cl net.Conn) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Skip("no loopback:", err)
	}
	t.Cleanup(func() { ln.Close() })
	done := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); done <- c }()
	cl, err = net.Dial(network, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl.Close() })
	srv = <-done
	t.Cleanup(func() { srv.Close() })
	return srv, cl
}

func tuple(c net.Conn) (peer, local netip.AddrPort) {
	return c.RemoteAddr().(*net.TCPAddr).AddrPort(), c.LocalAddr().(*net.TCPAddr).AddrPort()
}

func skipNoDiag(t *testing.T) {
	t.Helper()
	if err := ProbeSocketOwner(); err != nil {
		t.Skip("sock_diag unavailable:", err)
	}
}

// The calling process owns both ends here, so the client socket's owner is
// our own uid. The cross-uid case runs in TestSocketOwnerCrossUIDRoot and in
// the netns integration test.
func TestSocketOwnerSelf(t *testing.T) {
	skipNoDiag(t)
	for _, c := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		srv, _ := pair(t, c.network, c.addr)
		peer, local := tuple(srv)
		uid, err := SocketOwner(peer, local)
		if err != nil {
			t.Fatalf("%s: %v", c.network, err)
		}
		if int(uid) != os.Geteuid() {
			t.Fatalf("%s: owner %d, want %d", c.network, uid, os.Geteuid())
		}
	}
	// A v4 client of a dual-stack listener: the accepted conn may show the
	// v4-mapped form; it must still resolve.
	ln, err := net.Listen("tcp", "[::]:0")
	if err == nil {
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port
		go func() {
			c, _ := ln.Accept()
			if c != nil {
				peer, local := tuple(c)
				_, err := SocketOwner(peer, local)
				fmt.Fprintf(c, "%v\n", err)
				c.Close()
			}
		}()
		cl, err := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(port))
		if err == nil {
			line, _ := bufio.NewReader(cl).ReadString('\n')
			cl.Close()
			if strings.TrimSpace(line) != "<nil>" {
				t.Errorf("dual-stack listener, v4 client: %s", line)
			}
		}
	}
}

// The server end of the connection is not the client socket: asking with the
// tuple reversed must not answer with the server's (root's) uid.
func TestSocketOwnerNotServerEnd(t *testing.T) {
	skipNoDiag(t)
	srv, _ := pair(t, "tcp4", "127.0.0.1:0")
	peer, local := tuple(srv)
	if _, err := SocketOwner(netip.MustParseAddrPort("127.0.0.1:1"), local); !errors.Is(err, ErrNoSocket) {
		t.Fatalf("a tuple with no socket: %v", err)
	}
	// Reversed: the accepted socket itself has src=local, dst=peer. It is a
	// real socket of ours, so it resolves; the attribution layer always asks
	// with (peer, local), never the reverse. This documents the direction.
	if uid, err := SocketOwner(local, peer); err != nil || int(uid) != os.Geteuid() {
		t.Fatalf("reversed tuple (the server end): %d, %v", uid, err)
	}
}

// The kernel's exact lookup falls back to a listening socket on the source
// address and port; that must never be taken for the client.
func TestSocketOwnerIgnoresListener(t *testing.T) {
	skipNoDiag(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	other, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer other.Close()
	src := ln.Addr().(*net.TCPAddr).AddrPort()
	dst := other.Addr().(*net.TCPAddr).AddrPort()
	if uid, err := SocketOwner(src, dst); err == nil {
		t.Fatalf("a listener answered as client uid %d", uid)
	}
}

// A client that closed first leaves a TIME_WAIT entry, which the kernel
// reports with uid 0: that must not read as "the server".
func TestSocketOwnerTimeWait(t *testing.T) {
	skipNoDiag(t)
	srv, cl := pair(t, "tcp4", "127.0.0.1:0")
	peer, local := tuple(srv)
	cl.Close()
	buf := make([]byte, 1)
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = srv.Read(buf) // EOF: the client's FIN arrived
	srv.Close()          // our FIN; the client end goes to TIME_WAIT
	deadline := time.Now().Add(2 * time.Second)
	for {
		uid, err := SocketOwner(peer, local)
		if err != nil {
			if !errors.Is(err, ErrNoSocket) {
				t.Fatalf("closed client: %v, want ErrNoSocket", err)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("closed client still resolves to uid %d", uid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestSocketOwnerHelper is the client TestSocketOwnerCrossUIDRoot runs as each
// uid: it connects, sends its uid and waits for the verdict line.
func TestSocketOwnerHelper(t *testing.T) {
	addr := os.Getenv("ARTEX_SOCKOWNER_HELPER")
	if addr == "" {
		t.Skip("helper process only")
	}
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		fmt.Println("DIAL", err)
		os.Exit(3)
	}
	fmt.Fprintf(c, "%d\n", os.Geteuid())
	line, _ := bufio.NewReader(c).ReadString('\n')
	fmt.Print(line)
	os.Exit(0)
}

// TestSocketOwnerCrossUIDRoot runs clients as distinct uids against a
// listener of root and checks each accepted connection resolves to the uid
// of its client, for IPv4 and IPv6. Run as root, e.g. in a user namespace:
//
//	go test -c -o /tmp/x/egressfw.test ./egressfw
//	cd egressfw && unshare -r --map-auto -n sh -c 'ip link set lo up; /tmp/x/egressfw.test -test.run CrossUID -test.v'
//
// The test binary must be executable by the client uids.
func TestSocketOwnerCrossUIDRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (a user namespace with mapped sub-uids is enough)")
	}
	skipNoDiag(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		ln, err := net.Listen(c.network, c.addr)
		if err != nil {
			t.Logf("%s: %v (skipped)", c.network, err)
			continue
		}
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					peer, local := tuple(conn)
					uid, err := SocketOwner(peer, local)
					claimed, _ := bufio.NewReader(conn).ReadString('\n')
					if err != nil {
						fmt.Fprintf(conn, "ERR %v\n", err)
						return
					}
					fmt.Fprintf(conn, "OWNER %d CLAIMED %s\n", uid, strings.TrimSpace(claimed))
				}(conn)
			}
		}()
		for _, uid := range []uint32{20001, 20002, 0} {
			cmd := exec.Command(exe, "-test.run=^TestSocketOwnerHelper$")
			cmd.Dir = "/"
			cmd.Env = []string{"PATH=/usr/bin:/bin", "ARTEX_SOCKOWNER_HELPER=" + ln.Addr().String()}
			if uid != 0 {
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				if strings.Contains(string(out), "DIAL") || uid == 0 {
					t.Fatalf("%s uid %d: %v\n%s", c.network, uid, err, out)
				}
				t.Skipf("cannot run the helper as uid %d (is uid %d mapped, and the binary reachable?): %v\n%s", uid, uid, err, out)
			}
			want := fmt.Sprintf("OWNER %d CLAIMED %d", uid, uid)
			if !strings.Contains(string(out), want) {
				t.Errorf("%s uid %d: got %q, want %q", c.network, uid, strings.TrimSpace(string(out)), want)
			}
		}
		ln.Close()
	}
}
