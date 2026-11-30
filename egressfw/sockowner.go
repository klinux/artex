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

// errDumpInterrupted is a sock_diag dump answered with NLM_F_DUMP_INTR.
var errDumpInterrupted = errors.New("sock_diag: dump interrupted by a concurrent change (NLM_F_DUMP_INTR)")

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

// ErrAmbiguousSocket is returned by UDPSocketOwner when sockets of more than
// one uid could have sent the datagram: its source port is shared
// (SO_REUSEADDR, SO_REUSEPORT, or a wildcard and a specific bind), and the
// kernel cannot tell which of the sockets sent it.
var ErrAmbiguousSocket = errors.New("several sockets of different owners share the source port")

// UDPSocketOwner returns the owner uid of the UDP socket that sent a
// datagram from client (the datagram's source address) to relay (a local UDP
// socket of the caller).
//
// It enumerates every candidate socket: a udp_diag dump (NLM_F_DUMP), which
// the kernel filters by the source port, of the IPv4 and the IPv6 table (an
// IPv4 source can also be a dual-stack IPv6 socket, bound to :: or to the
// v4-mapped address), kept when the socket's local address is the client's
// or the wildcard; an IPv6-only socket is no candidate for an IPv4 source.
// Connected and unconnected sockets are candidates alike.
//
// Decision (fail closed, P3d): no candidate is ErrNoSocket; a candidate that
// is an orphan (no inode), in an unknown state, or connected to a peer other
// than the relay is an error; candidates of more than one uid are
// ErrAmbiguousSocket. Otherwise every candidate has the same uid, which is
// returned: one socket, or several sockets of one owner sharing the port.
// The caller compares it with the association's uid, so a datagram passes
// only when every socket that could have sent it belongs to the
// association's owner. A dump answer for another port, any netlink error and
// a malformed reply are errors as well.
//
// The answer is taken when the datagram is read, not when it was sent: a
// socket that sent from a shared port and was closed before the lookup is
// not seen (see the P3d note in docs/design/task-egress-isolation.md).
func UDPSocketOwner(client, relay netip.AddrPort) (uint32, error) {
	return udpSocketOwner(client, relay)
}

// SourceOwner returns the owner uid of the client socket that sent from
// client over network ("udp" or "tcp"), whatever its peer: the DNS stub's
// attribution of a redirected query (design 5.6), whose client socket is
// connected to the resolver it chose, not to the stub. It is for logging and
// rate limiting only, never for a scope decision.
//
// Like UDPSocketOwner it dumps the sockets of the client's port (both
// families for an IPv4 client) and refuses to guess: no candidate is
// ErrNoSocket, candidates of more than one uid are ErrAmbiguousSocket. A
// UDP candidate is bound to the client's address or the wildcard (an
// IPv6-only socket is no candidate for an IPv4 client); a TCP candidate has
// exactly the client's address and port and is a client socket
// (clientStates: no listener, timewait or request socket, which report
// uid 0). Orphans (no inode) are skipped: they send nothing.
func SourceOwner(network string, client netip.AddrPort) (uint32, error) {
	var proto uint8
	switch network {
	case "udp":
		proto = ipprotoUDP
	case "tcp":
		proto = ipprotoTCP
	default:
		return 0, fmt.Errorf("network %q", network)
	}
	return sourceOwner(proto, client)
}

// sourceOwnerFromAnswers applies the decision of SourceOwner to the dumped
// sockets of the client's port.
func sourceOwnerFromAnswers(answers []diagAnswer, proto uint8, client netip.AddrPort) (uint32, error) {
	client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
	var (
		uid        uint32
		candidates int
		uids       = map[uint32]bool{}
	)
	for _, a := range answers {
		if a.src.Port() != client.Port() || a.inode == 0 {
			continue
		}
		if a.family == afInet && client.Addr().Is6() {
			continue
		}
		if proto == ipprotoTCP {
			if a.src.Addr() != client.Addr() {
				continue
			}
			if _, ok := clientStates[a.state]; !ok {
				continue
			}
		} else {
			if a.src.Addr() != client.Addr() && !a.src.Addr().IsUnspecified() {
				continue
			}
			if a.family == afInet6 && client.Addr().Is4() && a.v6only {
				continue
			}
		}
		candidates++
		uids[a.uid] = true
		uid = a.uid
	}
	switch {
	case candidates == 0:
		return 0, fmt.Errorf("%w: no socket sends from %s", ErrNoSocket, client)
	case len(uids) > 1:
		return 0, fmt.Errorf("%w: %d sockets of %d uids send from %s", ErrAmbiguousSocket, candidates, len(uids), client)
	}
	return uid, nil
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
	nlmFDump          = 0x300 // NLM_F_ROOT | NLM_F_MATCH
	nlmFDumpIntr      = 0x10  // NLM_F_DUMP_INTR: the dump was interrupted
	inetDiagSKV6Only  = 11    // INET_DIAG_SKV6ONLY
	sockDiagByFamily  = 20
	inetDiagReqV2Len  = 56
	inetDiagMsgLen    = 72
	inetDiagNoCookie  = ^uint32(0)
	afInet            = 2
	afInet6           = 10
	ipprotoTCP        = 6
	ipprotoUDP        = 17
	diagRequestLength = nlmsgHdrLen + inetDiagReqV2Len
	inetDiagSockIDLen = 48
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

// encodeUDPDumpRequest builds the netlink message dumping the UDP sockets of
// family whose local port is port. udp_dump skips every socket whose local
// port differs from id.idiag_sport when it is not zero (and the same for
// id.idiag_dport, left zero: any peer), so the kernel returns only the
// sockets bound to that port; their addresses are filtered by the caller
// (udpOwnerFromAnswers). An address filter in the kernel would need the
// inet_diag bytecode (INET_DIAG_REQ_BYTECODE), whose bound-address
// conditions do not express "the address or the wildcard, or the v4-mapped
// address" any simpler; the few sockets of one port are cheap to filter here.
func encodeUDPDumpRequest(family uint8, port uint16, seq uint32) ([]byte, error) {
	return encodeDumpRequest(family, ipprotoUDP, port, seq)
}

// encodeDumpRequest is encodeUDPDumpRequest for proto (UDP or TCP: the
// kernel's TCP dump skips sockets by idiag_sport the same way).
func encodeDumpRequest(family, proto uint8, port uint16, seq uint32) ([]byte, error) {
	if proto != ipprotoUDP && proto != ipprotoTCP {
		return nil, fmt.Errorf("protocol %d", proto)
	}
	if family != afInet && family != afInet6 {
		return nil, fmt.Errorf("address family %d", family)
	}
	if port == 0 {
		return nil, errors.New("socket dump of port 0")
	}
	ne := binary.NativeEndian
	b := make([]byte, diagRequestLength)
	ne.PutUint32(b[0:], diagRequestLength)
	ne.PutUint16(b[4:], sockDiagByFamily)
	ne.PutUint16(b[6:], nlmFRequest|nlmFDump)
	ne.PutUint32(b[8:], seq)
	r := b[nlmsgHdrLen:]
	r[0] = family
	r[1] = proto
	ne.PutUint32(r[4:], ^uint32(0)) // idiag_states: every state
	binary.BigEndian.PutUint16(r[8:], port)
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
	// v6only is INET_DIAG_SKV6ONLY, which the kernel attaches to every
	// AF_INET6 answer: an IPv6-only socket cannot send IPv4.
	v6only bool
	// id is the answer's struct inet_diag_sockid as received (ports,
	// addresses, interface, cookie): SOCK_DESTROY names the socket with it.
	id [inetDiagSockIDLen]byte
}

// decodeDiagReply reads the netlink messages of one reply to the request
// numbered seq. It returns the socket answers; a NLMSG_ERROR with ENOENT is
// ErrNoSocket, any other error code is returned as such. Messages of another
// sequence number are skipped (a stale reply). An exact lookup is done with
// its first answer.
func decodeDiagReply(buf []byte, seq uint32) (answers []diagAnswer, done bool, err error) {
	answers, done, err = decodeDiagMessages(buf, seq)
	if err != nil || done {
		return answers, done, err
	}
	return answers, len(answers) > 0, nil
}

// decodeDiagMessages is decodeDiagReply for a dump: done is set only by
// NLMSG_DONE or NLMSG_ERROR, as a dump spans several reads.
func decodeDiagMessages(buf []byte, seq uint32) (answers []diagAnswer, done bool, err error) {
	ne := binary.NativeEndian
	for len(buf) > 0 {
		if len(buf) < nlmsgHdrLen {
			return nil, false, fmt.Errorf("sock_diag: truncated netlink header (%d bytes)", len(buf))
		}
		mlen := ne.Uint32(buf[0:])
		mtype := ne.Uint16(buf[4:])
		mflags := ne.Uint16(buf[6:])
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
		// The kernel sets NLM_F_DUMP_INTR on a dump whose table changed while
		// it was being walked: the answer set may be incomplete, so a missing
		// candidate could read as "one owner". Refuse rather than decide on it.
		if mflags&nlmFDumpIntr != 0 {
			return nil, true, errDumpInterrupted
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
			id := payload[4 : 4+inetDiagSockIDLen]
			copy(a.id[:], id)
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
			if a.v6only, err = readV6Only(payload[inetDiagMsgLen:]); err != nil {
				return nil, false, err
			}
			answers = append(answers, a)
		default:
			return nil, false, fmt.Errorf("sock_diag: unexpected netlink message type %d", mtype)
		}
	}
	return answers, false, nil
}

// readV6Only reads the INET_DIAG_SKV6ONLY attribute from the attributes
// after an inet_diag_msg; a malformed attribute is an error.
func readV6Only(attrs []byte) (bool, error) {
	ne := binary.NativeEndian
	v6only := false
	for len(attrs) > 0 {
		if len(attrs) < 4 {
			return false, fmt.Errorf("sock_diag: truncated attribute (%d bytes)", len(attrs))
		}
		alen, atype := int(ne.Uint16(attrs[0:])), ne.Uint16(attrs[2:])&0x3fff
		if alen < 4 || alen > len(attrs) {
			return false, fmt.Errorf("sock_diag: bad attribute length %d (have %d)", alen, len(attrs))
		}
		if atype == inetDiagSKV6Only {
			if alen < 5 {
				return false, errors.New("sock_diag: empty INET_DIAG_SKV6ONLY")
			}
			v6only = attrs[4] != 0
		}
		next := (alen + 3) &^ 3
		if next > len(attrs) {
			next = len(attrs)
		}
		attrs = attrs[next:]
	}
	return v6only, nil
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

// udpOwnerFromAnswers applies the decision of UDPSocketOwner to the dumped
// sockets of the client's port (both families).
func udpOwnerFromAnswers(answers []diagAnswer, client, relay netip.AddrPort) (uint32, error) {
	client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
	relay = netip.AddrPortFrom(relay.Addr().Unmap(), relay.Port())
	var (
		uid        uint32
		candidates int
		uids       = map[uint32]bool{}
	)
	for _, a := range answers {
		if a.src.Port() != client.Port() {
			// The dump is filtered by the port: anything else is malformed.
			return 0, fmt.Errorf("sock_diag: the dump of UDP port %d answered %s", client.Port(), a.src)
		}
		if a.src.Addr() != client.Addr() && !a.src.Addr().IsUnspecified() {
			continue // bound to another local address: cannot send from client
		}
		if a.family == afInet6 && client.Addr().Is4() && a.v6only {
			continue // an IPv6-only socket cannot send IPv4
		}
		if a.family == afInet && client.Addr().Is6() {
			continue
		}
		candidates++
		if a.dst.Port() != 0 && a.dst != relay {
			return 0, fmt.Errorf("%w: the UDP socket %s is connected to %s, not %s", ErrNoSocket, a.src, a.dst, relay)
		}
		if _, ok := udpStates[a.state]; !ok {
			return 0, fmt.Errorf("%w: the UDP socket %s is in state %d", ErrNoSocket, a.src, a.state)
		}
		if a.inode == 0 {
			return 0, fmt.Errorf("%w: the UDP socket %s has no inode (orphaned)", ErrNoSocket, a.src)
		}
		uids[a.uid] = true
		uid = a.uid
	}
	switch {
	case candidates == 0:
		return 0, fmt.Errorf("%w: no UDP socket is bound to %s", ErrNoSocket, client)
	case len(uids) > 1:
		return 0, fmt.Errorf("%w: %d UDP sockets of %d uids can send from %s", ErrAmbiguousSocket, candidates, len(uids), client)
	}
	return uid, nil
}
