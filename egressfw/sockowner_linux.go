//go:build linux

package egressfw

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// diagTimeout bounds one lookup: the kernel answers an exact lookup at once,
// so a timeout means something is wrong and the owner stays unknown.
const diagTimeout = time.Second

var diagSeq atomic.Uint32

// socketOwner asks the kernel for the socket src -> dst on a fresh
// NETLINK_SOCK_DIAG socket (one per lookup: no shared state between
// concurrent lookups, and nothing stale to read from a previous one).
func socketOwner(src, dst netip.AddrPort) (uint32, error) {
	answers, err := diagLookup(src, dst, ipprotoTCP)
	if err != nil {
		return 0, err
	}
	return ownerFromAnswers(answers, src, dst)
}

// udpSocketOwner dumps the UDP sockets bound to the client's port, of both
// families for an IPv4 client (dual-stack sockets), and applies the
// decision of UDPSocketOwner to them. No cache: an allow remembered for a
// source would let a socket of another uid that joins the port meanwhile
// pass unseen, which is the ambiguity this lookup exists to close; the dump
// costs two netlink round trips (BenchmarkUDPSocketOwner).
func udpSocketOwner(client, relay netip.AddrPort) (uint32, error) {
	client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
	if !client.IsValid() || client.Port() == 0 || client.Addr().Zone() != "" {
		return 0, fmt.Errorf("invalid UDP source %s", client)
	}
	families := []uint8{afInet6}
	if client.Addr().Is4() {
		families = []uint8{afInet, afInet6}
	}
	fd, err := openDiagSocket()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	var answers []diagAnswer
	for _, family := range families {
		seq := diagSeq.Add(1)
		req, err := encodeUDPDumpRequest(family, client.Port(), seq)
		if err != nil {
			return 0, err
		}
		got, err := diagExchange(fd, req, seq, true)
		if err != nil {
			return 0, err
		}
		answers = append(answers, got...)
	}
	return udpOwnerFromAnswers(answers, client, relay)
}

// sourceOwner dumps the sockets of proto bound to the client's port, of both
// families for an IPv4 client, and applies the decision of SourceOwner.
func sourceOwner(proto uint8, client netip.AddrPort) (uint32, error) {
	client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
	if !client.IsValid() || client.Port() == 0 || client.Addr().Zone() != "" {
		return 0, fmt.Errorf("invalid source %s", client)
	}
	families := []uint8{afInet6}
	if client.Addr().Is4() {
		families = []uint8{afInet, afInet6}
	}
	fd, err := openDiagSocket()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	var answers []diagAnswer
	for _, family := range families {
		seq := diagSeq.Add(1)
		req, err := encodeDumpRequest(family, proto, client.Port(), seq)
		if err != nil {
			return 0, err
		}
		got, err := diagExchange(fd, req, seq, true)
		if err != nil {
			return 0, err
		}
		answers = append(answers, got...)
	}
	return sourceOwnerFromAnswers(answers, proto, client)
}

// openDiagSocket opens a NETLINK_SOCK_DIAG socket with the receive timeout.
func openDiagSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return -1, fmt.Errorf("sock_diag socket: %w", err)
	}
	tv := unix.NsecToTimeval(diagTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("sock_diag timeout: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("sock_diag bind: %w", err)
	}
	return fd, nil
}

// diagExchange sends one request on fd and collects its answers: up to the
// first answer of an exact lookup, or up to NLMSG_DONE of a dump. A
// truncated read is an error (a dump answer lost is a candidate unseen).
func diagExchange(fd int, req []byte, seq uint32, dump bool) ([]diagAnswer, error) {
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("sock_diag send: %w", err)
	}
	buf := make([]byte, 32768)
	var answers []diagAnswer
	for {
		n, _, flags, from, err := unix.Recvmsg(fd, buf, nil, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, fmt.Errorf("sock_diag receive: %w", err)
		}
		// Only the kernel (port id 0) answers; anything else is ignored.
		if nl, ok := from.(*unix.SockaddrNetlink); !ok || nl.Pid != 0 {
			continue
		}
		if flags&unix.MSG_TRUNC != 0 {
			return nil, errors.New("sock_diag: truncated reply")
		}
		var got []diagAnswer
		var done bool
		if dump {
			got, done, err = decodeDiagMessages(buf[:n], seq)
		} else {
			got, done, err = decodeDiagReply(buf[:n], seq)
		}
		if err != nil {
			return nil, err
		}
		answers = append(answers, got...)
		if done {
			return answers, nil
		}
	}
}

// diagLookup sends one exact sock_diag request and collects its answers.
func diagLookup(src, dst netip.AddrPort, proto uint8) ([]diagAnswer, error) {
	seq := diagSeq.Add(1)
	req, err := encodeDiagRequestProto(src, dst, seq, proto)
	if err != nil {
		return nil, err
	}
	fd, err := openDiagSocket()
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	return diagExchange(fd, req, seq, false)
}

func probeSocketOwner() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("socket owner probe: listen on loopback: %w", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			c = nil
		}
		accepted <- c
	}()
	cl, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		return fmt.Errorf("socket owner probe: dial loopback: %w", err)
	}
	defer cl.Close()
	srv := <-accepted
	if srv == nil {
		return errors.New("socket owner probe: accept failed")
	}
	defer srv.Close()
	peer := srv.RemoteAddr().(*net.TCPAddr).AddrPort()
	local := srv.LocalAddr().(*net.TCPAddr).AddrPort()
	uid, err := SocketOwner(peer, local)
	if err != nil {
		return fmt.Errorf("socket owner probe (NETLINK_SOCK_DIAG; is tcp_diag available?): %w", err)
	}
	if want := uint32(os.Geteuid()); uid != want {
		return fmt.Errorf("socket owner probe: own socket reported as uid %d, want %d", uid, want)
	}
	return nil
}

func probeUDPSocketOwner() error {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return fmt.Errorf("UDP socket owner probe: listen on loopback: %w", err)
	}
	defer relay.Close()
	cl, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return fmt.Errorf("UDP socket owner probe: client socket: %w", err)
	}
	defer cl.Close()
	uid, err := UDPSocketOwner(cl.LocalAddr().(*net.UDPAddr).AddrPort(), relay.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		return fmt.Errorf("UDP socket owner probe (NETLINK_SOCK_DIAG; is udp_diag available?): %w", err)
	}
	if want := uint32(os.Geteuid()); uid != want {
		return fmt.Errorf("UDP socket owner probe: own socket reported as uid %d, want %d", uid, want)
	}
	return nil
}
