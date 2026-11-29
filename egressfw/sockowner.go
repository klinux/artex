package egressfw

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// ErrNoSocket is returned when no live client socket matches the connection:
// the client is gone, the tuple names no connection, or the kernel answered
// with a socket that is not the client end (a listener, a TIME_WAIT entry).
var ErrNoSocket = errors.New("no socket matches the connection")

// ErrUnsupported is returned by SocketOwner where the platform has no
// socket-owner lookup (every platform but Linux).
var ErrUnsupported = errors.New("socket owner lookup is not supported on this platform")

// SocketOwner returns the owner uid of the client end of a TCP connection
// accepted on a local listener. peer is the accepted connection's remote
// address (the client socket's local address); dst is the address the client
// connected to (the client socket's remote address): the listener's address,
// or for a redirected connection its original destination. The answer comes
// from the kernel, for the network namespace of the calling process, so a
// client cannot forge it: it is how a proxy learns which task a connection
// belongs to (design 5.7).
//
// It asks NETLINK_SOCK_DIAG for the one socket with that exact 4-tuple
// (inet_diag_req_v2, no dump) and fails closed: any error, an answer that is
// not exactly that tuple, a socket that is not a connected client socket
// (listening, TIME_WAIT, request sockets, whose uid the kernel does not
// track), or more than one answer is an error, never a guess. The caller must
// treat an error as "owner unknown".
func SocketOwner(peer, dst netip.AddrPort) (uint32, error) {
	return socketOwner(peer, dst)
}

// UDPSocketOwner returns the owner uid of the UDP socket that sent a
// datagram from client (the datagram's source address) to relay (a local UDP
// socket of the caller). The kernel is asked which socket a datagram from
// relay to client would be delivered to: the sender's socket, connected or
// not (udp_diag, an exact lookup like SocketOwner's). It fails closed in the
// same way: an answer whose local port is not the client's, or whose local
// address is neither the client's nor the wildcard, whose peer is neither
// the relay nor unset, an orphan, or several answers are errors.
//
// A UDP port can be shared with SO_REUSEADDR by sockets that all set it; the
// kernel then names one of them. The SOCKS5 relay pins the source address of
// an association, so a socket that joins a shared port of another uid is
// only possible when the other socket opted into sharing it.
func UDPSocketOwner(client, relay netip.AddrPort) (uint32, error) {
	return udpSocketOwner(client, relay)
}

// ProbeUDPSocketOwner checks that UDPSocketOwner works here (udp_diag).
func ProbeUDPSocketOwner() error { return probeUDPSocketOwner() }

// ProbeSocketOwner checks that SocketOwner works here: it opens a loopback
// connection and looks up its own client socket, which must be owned by the
// calling process's uid. Start-up runs it once so a missing kernel facility
// (no inet_diag / tcp_diag) is reported before any connection is attributed.
func ProbeSocketOwner() error { return probeSocketOwner() }

// Netlink and inet_diag constants (linux/netlink.h, linux/sock_diag.h,
// linux/inet_diag.h, netinet/tcp.h). Kept here, not taken from x/sys/unix,
// so the encoding can be tested on every platform.
const (
	nlmsgHdrLen       = 16
	nlmsgError        = 0x2
	nlmsgDone         = 0x3
	nlmFRequest       = 0x1
	sockDiagByFamily  = 20
	inetDiagReqV2Len  = 56
	inetDiagMsgLen    = 72
	inetDiagNoCookie  = ^uint32(0)
	afInet            = 2
	afInet6           = 10
	ipprotoTCP        = 6
	ipprotoUDP        = 17
	diagRequestLength = nlmsgHdrLen + inetDiagReqV2Len
)

// TCP states (include/net/tcp_states.h) in which a socket is a full client
// socket whose owner the kernel records. TCP_LISTEN, TCP_TIME_WAIT,
// TCP_NEW_SYN_RECV and TCP_SYN_RECV are not: a listener (the kernel's exact
// lookup falls back to listeners), a timewait or request mini-socket reports
// uid 0, which would read as "the server".
var clientStates = map[uint8]string{
	1:  "ESTABLISHED",
	2:  "SYN_SENT",
	4:  "FIN_WAIT1",
	5:  "FIN_WAIT2",
	8:  "CLOSE_WAIT",
	9:  "LAST_ACK",
	11: "CLOSING",
}

// encodeDiagRequest builds the netlink message asking for the TCP socket whose
// local address is src and remote address dst. Both must be of one family
// once unmapped; an IPv4 pair is asked as AF_INET, which the kernel matches
// against IPv4 sockets and dual-stack IPv6 sockets with v4-mapped addresses.
func encodeDiagRequest(src, dst netip.AddrPort, seq uint32) ([]byte, error) {
	return encodeDiagRequestProto(src, dst, seq, ipprotoTCP)
}

// encodeDiagRequestProto is encodeDiagRequest for protocol proto. For UDP the
// kernel reads src as the source of a datagram and dst as its destination
// (udp_dump_one); for TCP src is the socket's local address.
func encodeDiagRequestProto(src, dst netip.AddrPort, seq uint32, proto uint8) ([]byte, error) {
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	if !src.IsValid() || !dst.IsValid() {
		return nil, fmt.Errorf("invalid address pair %s -> %s", src, dst)
	}
	if src.Addr().Is4() != dst.Addr().Is4() {
		return nil, fmt.Errorf("address families differ: %s -> %s", src, dst)
	}
	if src.Addr().Zone() != "" || dst.Addr().Zone() != "" {
		return nil, fmt.Errorf("zoned addresses are not supported: %s -> %s", src, dst)
	}
	ne := binary.NativeEndian
	b := make([]byte, diagRequestLength)
	ne.PutUint32(b[0:], diagRequestLength)
	ne.PutUint16(b[4:], sockDiagByFamily)
	ne.PutUint16(b[6:], nlmFRequest)
	ne.PutUint32(b[8:], seq)
	ne.PutUint32(b[12:], 0) // port id: the kernel fills it
	r := b[nlmsgHdrLen:]
	r[0] = afInet6
	if src.Addr().Is4() {
		r[0] = afInet
	}
	r[1] = proto
	r[2] = 0                        // idiag_ext: no attributes
	r[3] = 0                        // pad
	ne.PutUint32(r[4:], ^uint32(0)) // idiag_states: ignored by the exact lookup
	putSockID(r[8:], src, dst)      // id: ports and addresses
	ne.PutUint32(r[44:], 0)         // id.idiag_if: any interface
	ne.PutUint32(r[48:], inetDiagNoCookie)
	ne.PutUint32(r[52:], inetDiagNoCookie)
	return b, nil
}

// putSockID writes the address part of struct inet_diag_sockid (36 bytes:
// sport, dport in network order, then src and dst as 16 bytes each); the
// interface and cookie that follow are written by the caller.
func putSockID(b []byte, src, dst netip.AddrPort) {
	binary.BigEndian.PutUint16(b[0:], src.Port())
	binary.BigEndian.PutUint16(b[2:], dst.Port())
	putAddr(b[4:20], src.Addr())
	putAddr(b[20:36], dst.Addr())
}

func putAddr(b []byte, a netip.Addr) {
	clear(b)
	if a.Is4() {
		v := a.As4()
		copy(b, v[:])
		return
	}
	v := a.As16()
	copy(b, v[:])
}

func readAddr(family uint8, b []byte) (netip.Addr, error) {
	switch family {
	case afInet:
		return netip.AddrFrom4([4]byte(b[:4])), nil
	case afInet6:
		return netip.AddrFrom16([16]byte(b[:16])).Unmap(), nil
	}
	return netip.Addr{}, fmt.Errorf("address family %d", family)
}

// diagAnswer is one inet_diag_msg of a reply.
type diagAnswer struct {
	family uint8
	state  uint8
	src    netip.AddrPort
	dst    netip.AddrPort
	uid    uint32
	inode  uint32
}

// decodeDiagReply reads the netlink messages of one reply to the request
// numbered seq. It returns the socket answers; a NLMSG_ERROR with ENOENT is
// ErrNoSocket, any other error code is returned as such. Messages of another
// sequence number are skipped (a stale reply).
func decodeDiagReply(buf []byte, seq uint32) (answers []diagAnswer, done bool, err error) {
	ne := binary.NativeEndian
	for len(buf) > 0 {
		if len(buf) < nlmsgHdrLen {
			return nil, false, fmt.Errorf("sock_diag: truncated netlink header (%d bytes)", len(buf))
		}
		mlen := ne.Uint32(buf[0:])
		mtype := ne.Uint16(buf[4:])
		mseq := ne.Uint32(buf[8:])
		if mlen < nlmsgHdrLen || int(mlen) > len(buf) {
			return nil, false, fmt.Errorf("sock_diag: bad netlink message length %d (have %d)", mlen, len(buf))
		}
		payload := buf[nlmsgHdrLen:mlen]
		// Messages are aligned to 4 bytes.
		next := (int(mlen) + 3) &^ 3
		if next > len(buf) {
			next = len(buf)
		}
		buf = buf[next:]
		if mseq != seq {
			continue
		}
		switch mtype {
		case nlmsgDone:
			return answers, true, nil
		case nlmsgError:
			if len(payload) < 4 {
				return nil, false, errors.New("sock_diag: truncated error message")
			}
			code := int32(ne.Uint32(payload))
			if code == 0 { // an ACK
				return answers, true, nil
			}
			if -code == 2 { // ENOENT
				return nil, true, ErrNoSocket
			}
			return nil, true, fmt.Errorf("sock_diag: kernel error %d", -code)
		case sockDiagByFamily:
			if len(payload) < inetDiagMsgLen {
				return nil, false, fmt.Errorf("sock_diag: truncated inet_diag_msg (%d bytes)", len(payload))
			}
			a := diagAnswer{family: payload[0], state: payload[1]}
			id := payload[4:52]
			sa, err := readAddr(a.family, id[4:20])
			if err != nil {
				return nil, false, fmt.Errorf("sock_diag: %w", err)
			}
			da, err := readAddr(a.family, id[20:36])
			if err != nil {
				return nil, false, fmt.Errorf("sock_diag: %w", err)
			}
			a.src = netip.AddrPortFrom(sa, binary.BigEndian.Uint16(id[0:]))
			a.dst = netip.AddrPortFrom(da, binary.BigEndian.Uint16(id[2:]))
			a.uid = ne.Uint32(payload[64:])
			a.inode = ne.Uint32(payload[68:])
			answers = append(answers, a)
		default:
			return nil, false, fmt.Errorf("sock_diag: unexpected netlink message type %d", mtype)
		}
	}
	return answers, len(answers) > 0, nil
}

// ownerFromAnswers applies the fail-closed rules to the decoded answers of
// the lookup of src -> dst.
func ownerFromAnswers(answers []diagAnswer, src, dst netip.AddrPort) (uint32, error) {
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	switch len(answers) {
	case 0:
		return 0, ErrNoSocket
	case 1:
	default:
		return 0, fmt.Errorf("sock_diag: %d sockets answer %s -> %s", len(answers), src, dst)
	}
	a := answers[0]
	if a.src != src || a.dst != dst {
		// The exact lookup falls back to a listener on the source address; a
		// different tuple is never the client socket.
		return 0, fmt.Errorf("%w: the kernel answered %s -> %s for %s -> %s", ErrNoSocket, a.src, a.dst, src, dst)
	}
	if _, ok := clientStates[a.state]; !ok {
		return 0, fmt.Errorf("%w: the socket of %s -> %s is in TCP state %d, not a connected client", ErrNoSocket, src, dst, a.state)
	}
	if a.inode == 0 {
		// A socket without an inode (orphaned, closed by its process) has no
		// owner left to attribute.
		return 0, fmt.Errorf("%w: the socket of %s -> %s has no inode (orphaned)", ErrNoSocket, src, dst)
	}
	return a.uid, nil
}

// UDP socket states as udp_diag reports them: TCP_ESTABLISHED for a connected
// socket, TCP_CLOSE for an unconnected one.
var udpStates = map[uint8]string{1: "ESTABLISHED", 7: "UNCONNECTED"}

// udpOwnerFromAnswers applies the fail-closed rules to the answers of the
// lookup of the socket of client that sent to relay.
func udpOwnerFromAnswers(answers []diagAnswer, client, relay netip.AddrPort) (uint32, error) {
	client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
	relay = netip.AddrPortFrom(relay.Addr().Unmap(), relay.Port())
	switch len(answers) {
	case 0:
		return 0, ErrNoSocket
	case 1:
	default:
		return 0, fmt.Errorf("sock_diag: %d UDP sockets answer %s", len(answers), client)
	}
	a := answers[0]
	if a.src.Port() != client.Port() || (a.src.Addr() != client.Addr() && !a.src.Addr().IsUnspecified()) {
		return 0, fmt.Errorf("%w: the kernel answered the UDP socket %s for %s", ErrNoSocket, a.src, client)
	}
	if a.dst.Port() != 0 && a.dst != relay {
		return 0, fmt.Errorf("%w: the UDP socket %s is connected to %s, not %s", ErrNoSocket, client, a.dst, relay)
	}
	if _, ok := udpStates[a.state]; !ok {
		return 0, fmt.Errorf("%w: the UDP socket %s is in state %d", ErrNoSocket, client, a.state)
	}
	if a.inode == 0 {
		return 0, fmt.Errorf("%w: the UDP socket %s has no inode (orphaned)", ErrNoSocket, client)
	}
	return a.uid, nil
}
