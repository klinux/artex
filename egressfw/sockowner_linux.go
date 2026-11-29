//go:build linux

package egressfw

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// ErrNoSocket is returned when no socket matches the connection.
var ErrNoSocket = errors.New("no socket matches the connection")

// SocketOwner returns the owner uid of the client end of a TCP connection
// accepted on a local listener. peer is the accepted connection's remote
// address (the client socket's local address), local its local address (the
// client socket's remote address). The answer comes from the kernel, for the
// network namespace of the calling process, so a client cannot forge it: it
// is how a proxy learns which task a connection belongs to.
//
// The prototype reads /proc/net/tcp and /proc/net/tcp6; a production version
// should ask NETLINK_SOCK_DIAG for the one socket (inet_diag_req_v2 with the
// exact 4-tuple), which does not scan every socket of the namespace.
func SocketOwner(peer, local netip.AddrPort) (uint32, error) {
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	files := []string{"/proc/net/tcp6"}
	if peer.Addr().Is4() {
		// An IPv4 client may use a v4 socket (tcp) or a dual-stack v6 socket
		// with a v4-mapped address (tcp6).
		files = []string{"/proc/net/tcp", "/proc/net/tcp6"}
	}
	for _, f := range files {
		uid, err := socketOwnerIn(f, peer, local)
		if err == nil {
			return uid, nil
		}
		if !errors.Is(err, ErrNoSocket) && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
	}
	return 0, ErrNoSocket
}

func socketOwnerIn(path string, peer, local netip.AddrPort) (uint32, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	first := true
	for sc.Scan() {
		if first { // header
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		la, err1 := parseProcAddr(fields[1])
		ra, err2 := parseProcAddr(fields[2])
		if err1 != nil || err2 != nil {
			continue
		}
		if la == peer && ra == local {
			uid, err := strconv.ParseUint(fields[7], 10, 32)
			if err != nil {
				return 0, fmt.Errorf("%s: uid %q: %w", path, fields[7], err)
			}
			return uint32(uid), nil
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, ErrNoSocket
}

// parseProcAddr reads "0100007F:1F90" (IPv4) or a 32-hex-digit IPv6 address:
// each 32-bit word is in host byte order (little endian on the platforms ARTEX
// ships for).
func parseProcAddr(s string) (netip.AddrPort, error) {
	hexAddr, hexPort, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("malformed %q", s)
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	raw, err := hex.DecodeString(hexAddr)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, fmt.Errorf("malformed address %q", hexAddr)
	}
	out := make([]byte, len(raw))
	for i := 0; i < len(raw); i += 4 {
		binary.BigEndian.PutUint32(out[i:], binary.LittleEndian.Uint32(raw[i:]))
	}
	addr, _ := netip.AddrFromSlice(out)
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
}
