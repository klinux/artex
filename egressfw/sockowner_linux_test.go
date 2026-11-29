//go:build linux

package egressfw

import (
	"net"
	"net/netip"
	"os"
	"testing"
)

func TestParseProcAddr(t *testing.T) {
	cases := map[string]string{
		"0100007F:1F90":                         "127.0.0.1:8080",
		"0B00007F:0035":                         "127.0.0.11:53",
		"00000000000000000000000001000000:0050": "[::1]:80",
		"0000000000000000FFFF00000100007F:0438": "127.0.0.1:1080", // v4-mapped on a v6 socket
		"B80D0120000000000000000001000000:01BB": "[2001:db8::1]:443",
	}
	for in, want := range cases {
		got, err := parseProcAddr(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got != netip.MustParseAddrPort(want) {
			t.Errorf("%s = %s, want %s", in, got, want)
		}
	}
	for _, bad := range []string{"", "0100007F", "XYZ:0050", "0100:0050", "0100007F:FFFFF"} {
		if _, err := parseProcAddr(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

// The calling process owns both ends here, so the client socket's owner is
// our own uid. The cross-uid case runs in the netns integration test.
func TestSocketOwnerSelf(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback:", err)
	}
	defer ln.Close()
	done := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); done <- c }()
	cl, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	srv := <-done
	defer srv.Close()
	peer := srv.RemoteAddr().(*net.TCPAddr).AddrPort()
	local := srv.LocalAddr().(*net.TCPAddr).AddrPort()
	uid, err := SocketOwner(peer, local)
	if err != nil {
		t.Fatal(err)
	}
	if int(uid) != os.Getuid() {
		t.Fatalf("owner %d, want %d", uid, os.Getuid())
	}
	if _, err := SocketOwner(netip.MustParseAddrPort("127.0.0.1:1"), local); err == nil {
		t.Fatal("a tuple with no socket must not resolve")
	}
}
