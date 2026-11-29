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

// udpSocketOwner asks for the UDP socket a datagram relay -> client reaches.
func udpSocketOwner(client, relay netip.AddrPort) (uint32, error) {
	answers, err := diagLookup(relay, client, ipprotoUDP)
	if err != nil {
		return 0, err
	}
	return udpOwnerFromAnswers(answers, client, relay)
}

// diagLookup sends one exact sock_diag request and collects its answers.
func diagLookup(src, dst netip.AddrPort, proto uint8) ([]diagAnswer, error) {
	seq := diagSeq.Add(1)
	req, err := encodeDiagRequestProto(src, dst, seq, proto)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, fmt.Errorf("sock_diag socket: %w", err)
	}
	defer unix.Close(fd)
	tv := unix.NsecToTimeval(diagTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, fmt.Errorf("sock_diag timeout: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("sock_diag bind: %w", err)
	}
	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Sendto(fd, req, 0, kernel); err != nil {
		return nil, fmt.Errorf("sock_diag send: %w", err)
	}
	buf := make([]byte, 8192)
	var answers []diagAnswer
	for {
		n, from, err := unix.Recvfrom(fd, buf, 0)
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
		got, done, err := decodeDiagReply(buf[:n], seq)
		if err != nil {
			return nil, err
		}
		answers = append(answers, got...)
		if done {
			break
		}
	}
	return answers, nil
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
