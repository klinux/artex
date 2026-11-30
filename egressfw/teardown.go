package egressfw

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Direct-flow teardown (design 5.7.1, phase P3c). Removing a destination
// from a uid's sets stops new connections to it and rejects the next packet
// of an established one (the ruleset has no "ct state established accept"),
// but leaves the flow's conntrack entry, with its NAT binding, and the
// agent's socket open. After a narrowing update or a removal the server
// ends both:
//
//   - FlushConntrack deletes the conntrack entries marked with the uid (each
//     task chain opens with "ct state new ct mark set <uid>", so every new
//     flow the uid's chain judges carries it) whose original destination the
//     filter selects (ctnetlink, the
//     netlink form of `conntrack -D --mark <uid> -d <ip>`);
//   - DestroySockets destroys the uid's TCP and connected UDP sockets whose
//     peer the filter selects (sock_diag SOCK_DESTROY, what `ss -K` does).
//     Where the kernel lacks it (CONFIG_INET_DIAG_DESTROY), ErrDestroyUnsupported:
//     the flow is already dead from the agent's side (every outgoing packet
//     rejected) and the reap on task stop ends the socket.
//
// Both act only in the calling process's network namespace and need
// CAP_NET_ADMIN there.

// ErrDestroyUnsupported is returned by DestroySockets when the kernel cannot
// destroy sockets (no CONFIG_INET_DIAG_DESTROY: EOPNOTSUPP).
var ErrDestroyUnsupported = errors.New("the kernel cannot destroy sockets (SOCK_DESTROY unsupported: CONFIG_INET_DIAG_DESTROY)")

// ProbeTeardown checks, in the calling process's network namespace, that
// the direct-flow teardown works here, by doing it: a ctnetlink dump (the
// conntrack netlink interface, filtered by a mark no flow carries), and the
// SOCK_DESTROY of the client end of a loopback TCP connection of its own,
// which must then fail with ECONNABORTED. A kernel without SOCK_DESTROY is
// ErrDestroyUnsupported. Reading the kernel configuration instead would miss
// a missing module (inet_diag, tcp_diag, nf_conntrack_netlink), a missing
// CAP_NET_ADMIN and a seccomp or LSM refusal; the operation itself covers
// them all.
func ProbeTeardown() error { return probeTeardown() }

// FlowFilter selects the direct flows of one uid that a revocation ends.
type FlowFilter struct {
	// UID owns the flows (the socket's uid, the flow's ct mark).
	UID uint32
	// Removed are the destinations the uid lost.
	Removed []Allow
	// Keep is the uid's current allow list: a flow it still covers (a
	// narrower entry removed under a wider one that stays) is left alone.
	Keep []Allow
}

// Match reports whether a flow of the uid to dst (protocol number proto,
// destination port dport; 0 for a protocol without ports) is ended: a
// removed entry covers it and no kept entry does.
func (f FlowFilter) Match(dst netip.Addr, proto uint8, dport uint16) bool {
	return coversFlow(f.Removed, dst, proto, dport) && !coversFlow(f.Keep, dst, proto, dport)
}

// Sweep selects, across every uid, the direct flows of policed uids that
// their current configuration does not keep: the start-up cleanup, where
// nothing tells what an earlier server process had allowed, so every
// destination counts as removed ("universe minus the kept list").
type Sweep struct {
	// Policed reports whether uid is under the policy.
	Policed func(uid uint32) bool
	// Keep returns what uid may still reach directly: its allow list and
	// what every policed uid reaches (Config.Reachable).
	Keep func(uid uint32) []Allow
}

// flowSelector is what the teardown dumps filter with: FlowFilter (one uid,
// by ct mark in the kernel) or Sweep (every policed uid).
type flowSelector interface {
	// mark is the ct mark the kernel filters the conntrack dump by.
	mark() (uint32, bool)
	selects(uid uint32, dst netip.Addr, proto uint8, dport uint16) bool
}

func (f FlowFilter) mark() (uint32, bool) { return f.UID, true }

func (f FlowFilter) selects(uid uint32, dst netip.Addr, proto uint8, dport uint16) bool {
	return uid == f.UID && f.Match(dst, proto, dport)
}

func (s Sweep) mark() (uint32, bool) { return 0, false }

func (s Sweep) selects(uid uint32, dst netip.Addr, proto uint8, dport uint16) bool {
	return s.Policed != nil && s.Policed(uid) && (s.Keep == nil || !coversFlow(s.Keep(uid), dst, proto, dport))
}

// Reachable is what every policed uid reaches besides its own allow list,
// as the ruleset accepts it: the local listeners (the DNS stub among them in
// redirect mode), DNS (the resolvers, or in redirect mode port 53 of every
// address of each family translated to a stub) and the SOCKS5 UDP relay
// sockets. The
// start-up sweep keeps flows to these.
func (c Config) Reachable() []Allow {
	var out []Allow
	host := func(a netip.Addr) netip.Prefix {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen())
	}
	for _, ap := range c.localTCP() {
		out = append(out, Allow{Prefix: host(ap.Addr()), Proto: ProtoTCP, Port: ap.Port()})
	}
	for _, ap := range c.localUDP() {
		out = append(out, Allow{Prefix: host(ap.Addr()), Proto: ProtoUDP, Port: ap.Port()})
	}
	for _, r := range c.RelayUDP {
		out = append(out, Allow{Prefix: host(r.Addr.Addr()), Proto: ProtoUDP, Port: r.Addr.Port()})
	}
	switch c.DNS.Mode {
	case DNSResolvers:
		for _, ap := range c.DNS.Resolvers {
			out = append(out, Allow{Prefix: host(ap.Addr()), Port: ap.Port()})
		}
	case DNSRedirect:
		// Port 53 of every address is kept only for a family that is
		// translated to a stub: without Stub6 the ruleset refuses IPv6 DNS,
		// so an IPv6 port-53 flow is not kept either.
		if c.DNS.Stub4.IsValid() {
			out = append(out, Allow{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Port: 53})
		}
		if c.DNS.Stub6.IsValid() {
			out = append(out, Allow{Prefix: netip.MustParsePrefix("::/0"), Port: 53})
		}
	}
	return out
}

func coversFlow(list []Allow, dst netip.Addr, proto uint8, dport uint16) bool {
	dst = dst.Unmap()
	for _, a := range list {
		if a.covers(dst, proto, dport) {
			return true
		}
	}
	return false
}

// covers mirrors the set elements an Allow becomes (taskElems): port 0 is
// the whole address, every protocol; a port is TCP and/or UDP to that port.
func (a Allow) covers(dst netip.Addr, proto uint8, dport uint16) bool {
	if !unmapPrefix(a.Prefix).Masked().Contains(dst) {
		return false
	}
	if a.Port == 0 {
		return true
	}
	if dport != a.Port {
		return false
	}
	switch proto {
	case ipprotoTCP:
		return a.Proto == ProtoAny || a.Proto == ProtoTCP
	case ipprotoUDP:
		return a.Proto == ProtoAny || a.Proto == ProtoUDP
	}
	return false
}

// FlushConntrack deletes the conntrack entries of f.UID (ct mark) whose
// original destination f matches, and returns how many it deleted. An entry
// gone meanwhile is not an error; an interrupted dump is tried again, then
// is an error.
func FlushConntrack(f FlowFilter) (int, error) {
	if len(f.Removed) == 0 {
		return 0, nil
	}
	return flushConntrack(f)
}

// SweepConntrack deletes the conntrack entries marked with a policed uid
// whose original destination s does not keep (the start-up cleanup). An
// entry without a mark was not created through the ruleset and is left: no
// rule accepts on conntrack state, so it carries nothing past the sets.
func SweepConntrack(s Sweep) (int, error) { return flushConntrack(s) }

// ctnetlink constants (linux/netfilter/nfnetlink.h, nfnetlink_conntrack.h).
const (
	nlmFAck           = 0x4
	nfnlSubsysCTNL    = 1
	ipctnlMsgCTNew    = 0
	ipctnlMsgCTGet    = 1
	ipctnlMsgCTDelete = 2
	nfgenMsgLen       = 4
	nlaHdrLen         = 4
	nlaTypeMask       = 0x3fff
	nlaFNested        = 0x8000
	ctaTupleOrig      = 1
	ctaMark           = 8
	ctaID             = 12
	ctaZone           = 18
	ctaMarkMask       = 21
	ctaTupleIP        = 1
	ctaTupleProto     = 2
	ctaIPV4Dst        = 2
	ctaIPV6Dst        = 4
	ctaProtoNum       = 1
	ctaProtoDstPort   = 3
	ctMsgType         = nfnlSubsysCTNL<<8 | ipctnlMsgCTNew
	ctGetMsgType      = nfnlSubsysCTNL<<8 | ipctnlMsgCTGet
	ctDeleteMsgType   = nfnlSubsysCTNL<<8 | ipctnlMsgCTDelete
	afUnspec          = 0
	errnoENOENT       = 2
	errnoEOPNOTSUPP   = 95
)

// ctEntry is one conntrack entry of a dump: what the filter reads, and the
// attributes a delete of exactly that entry sends back verbatim.
type ctEntry struct {
	family uint8
	dst    netip.Addr
	proto  uint8
	dport  uint16
	mark   uint32
	marked bool
	// tuple, id and zone are the CTA_TUPLE_ORIG, CTA_ID and CTA_ZONE
	// attributes as received (header included); id and zone may be empty.
	tuple, id, zone []byte
}

func putNlmsgHdr(b []byte, length uint32, typ, flags uint16, seq uint32) {
	ne := binary.NativeEndian
	ne.PutUint32(b[0:], length)
	ne.PutUint16(b[4:], typ)
	ne.PutUint16(b[6:], flags)
	ne.PutUint32(b[8:], seq)
	ne.PutUint32(b[12:], 0)
}

func appendAttr(b []byte, typ uint16, val []byte) []byte {
	ne := binary.NativeEndian
	hdr := make([]byte, nlaHdrLen)
	ne.PutUint16(hdr[0:], uint16(nlaHdrLen+len(val)))
	ne.PutUint16(hdr[2:], typ)
	b = append(b, hdr...)
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// encodeCTDumpRequest builds the dump of the conntrack entries of both
// families (AF_UNSPEC), filtered by the kernel to those whose mark is mark
// when filtered is set.
func encodeCTDumpRequest(mark uint32, filtered bool, seq uint32) []byte {
	b := make([]byte, nlmsgHdrLen+nfgenMsgLen)
	b[nlmsgHdrLen] = afUnspec // nfgen_family; version 0, res_id 0
	if filtered {
		var v [4]byte
		binary.BigEndian.PutUint32(v[:], mark)
		b = appendAttr(b, ctaMark, v[:])
		binary.BigEndian.PutUint32(v[:], ^uint32(0))
		b = appendAttr(b, ctaMarkMask, v[:])
	}
	putNlmsgHdr(b, uint32(len(b)), ctGetMsgType, nlmFRequest|nlmFDump, seq)
	return b
}

// encodeCTDeleteRequest builds the delete of exactly the entry e: its
// original tuple, and its id (the kernel refuses with ENOENT an entry whose
// id differs, so a reused tuple is not deleted) and zone when present.
func encodeCTDeleteRequest(e ctEntry, seq uint32) []byte {
	b := make([]byte, nlmsgHdrLen+nfgenMsgLen)
	b[nlmsgHdrLen] = e.family
	for _, a := range [][]byte{e.tuple, e.id, e.zone} {
		b = append(b, a...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	putNlmsgHdr(b, uint32(len(b)), ctDeleteMsgType, nlmFRequest|nlmFAck, seq)
	return b
}

// nlAttrs walks a netlink attribute stream, calling fn with the type (flags
// masked), the value and the whole attribute (header included).
func nlAttrs(b []byte, fn func(typ uint16, val, whole []byte) error) error {
	ne := binary.NativeEndian
	for len(b) > 0 {
		if len(b) < nlaHdrLen {
			return fmt.Errorf("truncated attribute (%d bytes)", len(b))
		}
		alen := int(ne.Uint16(b[0:]))
		if alen < nlaHdrLen || alen > len(b) {
			return fmt.Errorf("bad attribute length %d (have %d)", alen, len(b))
		}
		if err := fn(ne.Uint16(b[2:])&nlaTypeMask, b[nlaHdrLen:alen], b[:alen]); err != nil {
			return err
		}
		next := (alen + 3) &^ 3
		if next > len(b) {
			next = len(b)
		}
		b = b[next:]
	}
	return nil
}

// decodeCTEntry reads one IPCTNL_MSG_CT_NEW message of a dump (the payload
// after the netlink header).
func decodeCTEntry(payload []byte) (ctEntry, error) {
	if len(payload) < nfgenMsgLen {
		return ctEntry{}, errors.New("ctnetlink: truncated nfgenmsg")
	}
	e := ctEntry{family: payload[0]}
	if e.family != afInet && e.family != afInet6 {
		return ctEntry{}, fmt.Errorf("ctnetlink: address family %d", e.family)
	}
	err := nlAttrs(payload[nfgenMsgLen:], func(typ uint16, val, whole []byte) error {
		switch typ {
		case ctaTupleOrig:
			e.tuple = append([]byte(nil), whole...)
			return decodeCTTuple(&e, val)
		case ctaMark:
			if len(val) != 4 {
				return errors.New("bad CTA_MARK")
			}
			e.mark, e.marked = binary.BigEndian.Uint32(val), true
		case ctaID:
			e.id = append([]byte(nil), whole...)
		case ctaZone:
			e.zone = append([]byte(nil), whole...)
		}
		return nil
	})
	if err != nil {
		return ctEntry{}, fmt.Errorf("ctnetlink: %w", err)
	}
	if e.tuple == nil || !e.dst.IsValid() {
		return ctEntry{}, errors.New("ctnetlink: entry without an original tuple")
	}
	return e, nil
}

func decodeCTTuple(e *ctEntry, b []byte) error {
	return nlAttrs(b, func(typ uint16, val, _ []byte) error {
		switch typ {
		case ctaTupleIP:
			return nlAttrs(val, func(typ uint16, val, _ []byte) error {
				switch {
				case typ == ctaIPV4Dst && len(val) == 4:
					e.dst = netip.AddrFrom4([4]byte(val))
				case typ == ctaIPV6Dst && len(val) == 16:
					e.dst = netip.AddrFrom16([16]byte(val)).Unmap()
				case typ == ctaIPV4Dst || typ == ctaIPV6Dst:
					return errors.New("bad destination address")
				}
				return nil
			})
		case ctaTupleProto:
			return nlAttrs(val, func(typ uint16, val, _ []byte) error {
				switch typ {
				case ctaProtoNum:
					if len(val) < 1 {
						return errors.New("bad CTA_PROTO_NUM")
					}
					e.proto = val[0]
				case ctaProtoDstPort:
					if len(val) != 2 {
						return errors.New("bad CTA_PROTO_DST_PORT")
					}
					e.dport = binary.BigEndian.Uint16(val)
				}
				return nil
			})
		}
		return nil
	})
}

// decodeCTMessages reads the netlink messages of one read of a ctnetlink
// reply to seq. A dump ends at NLMSG_DONE; a delete at its ACK (an error
// message with code 0). errno is the kernel's error code of a NLMSG_ERROR
// (0 when none); intr reports NLM_F_DUMP_INTR on any message.
func decodeCTMessages(buf []byte, seq uint32) (entries []ctEntry, done bool, errno int32, intr bool, err error) {
	ne := binary.NativeEndian
	for len(buf) > 0 {
		if len(buf) < nlmsgHdrLen {
			return nil, false, 0, false, fmt.Errorf("ctnetlink: truncated netlink header (%d bytes)", len(buf))
		}
		mlen := ne.Uint32(buf[0:])
		mtype := ne.Uint16(buf[4:])
		mflags := ne.Uint16(buf[6:])
		mseq := ne.Uint32(buf[8:])
		if mlen < nlmsgHdrLen || int(mlen) > len(buf) {
			return nil, false, 0, false, fmt.Errorf("ctnetlink: bad netlink message length %d (have %d)", mlen, len(buf))
		}
		payload := buf[nlmsgHdrLen:mlen]
		next := (int(mlen) + 3) &^ 3
		if next > len(buf) {
			next = len(buf)
		}
		buf = buf[next:]
		if mseq != seq {
			continue
		}
		if mflags&nlmFDumpIntr != 0 {
			intr = true
		}
		switch mtype {
		case nlmsgDone:
			return entries, true, 0, intr, nil
		case nlmsgError:
			if len(payload) < 4 {
				return nil, false, 0, intr, errors.New("ctnetlink: truncated error message")
			}
			return entries, true, -int32(ne.Uint32(payload)), intr, nil
		case ctMsgType:
			e, err := decodeCTEntry(payload)
			if err != nil {
				return nil, false, 0, intr, err
			}
			entries = append(entries, e)
		default:
			return nil, false, 0, intr, fmt.Errorf("ctnetlink: unexpected netlink message type %#x", mtype)
		}
	}
	return entries, false, 0, intr, nil
}

// selectCTEntries keeps the marked entries the selector ends, the mark
// read as the uid (checked again here: a kernel that ignores the mark filter
// dumps every entry).
func selectCTEntries(entries []ctEntry, sel flowSelector) []ctEntry {
	var out []ctEntry
	for _, e := range entries {
		if !e.marked {
			continue
		}
		if sel.selects(e.mark, e.dst, e.proto, e.dport) {
			out = append(out, e)
		}
	}
	return out
}

// DestroySockets destroys the TCP sockets and the connected UDP sockets of
// f.UID whose peer f matches (SOCK_DESTROY; the agent sees ECONNABORTED),
// and returns how many it destroyed. An unconnected UDP socket names no peer
// and is not touched: each datagram it sends to a removed destination is
// rejected by the ruleset. A socket gone meanwhile is not an error; a kernel
// without SOCK_DESTROY is ErrDestroyUnsupported.
func DestroySockets(f FlowFilter) (int, error) {
	if len(f.Removed) == 0 {
		return 0, nil
	}
	return destroySockets(f)
}

// SweepSockets destroys the TCP and connected UDP sockets of policed uids
// whose peer s does not keep (the start-up cleanup).
func SweepSockets(s Sweep) (int, error) { return destroySockets(s) }

const (
	sockDestroy = 21 // SOCK_DESTROY
	tcpListen   = 10
	tcpTimeWait = 6
	tcpNewSyn   = 12
)

// destroyStates are the TCP states dumped for a teardown: every state but a
// listener (no peer) and the TIME_WAIT and request mini-sockets (uid 0, no
// process behind them).
const destroyStates = ^uint32(0) &^ (1<<tcpListen | 1<<tcpTimeWait | 1<<tcpNewSyn)

// encodeSockDumpRequest builds the dump of every socket of family and proto
// in states (an inet_diag_req_v2 with a zero id: no port filter).
func encodeSockDumpRequest(family, proto uint8, states uint32, seq uint32) []byte {
	ne := binary.NativeEndian
	b := make([]byte, diagRequestLength)
	putNlmsgHdr(b, diagRequestLength, sockDiagByFamily, nlmFRequest|nlmFDump, seq)
	r := b[nlmsgHdrLen:]
	r[0], r[1] = family, proto
	ne.PutUint32(r[4:], states)
	ne.PutUint32(r[48:], inetDiagNoCookie)
	ne.PutUint32(r[52:], inetDiagNoCookie)
	return b
}

// encodeSockDestroyRequest builds the SOCK_DESTROY of the socket a dump
// answered: its family, proto and id verbatim (the cookie included, so a
// socket that reused the tuple since is not destroyed).
func encodeSockDestroyRequest(a diagAnswer, proto uint8, seq uint32) []byte {
	ne := binary.NativeEndian
	b := make([]byte, diagRequestLength)
	putNlmsgHdr(b, diagRequestLength, sockDestroy, nlmFRequest|nlmFAck, seq)
	r := b[nlmsgHdrLen:]
	r[0], r[1] = a.family, proto
	ne.PutUint32(r[4:], ^uint32(0))
	copy(r[8:8+inetDiagSockIDLen], a.id[:])
	return b
}

// selectSockets keeps the sockets with a peer the selector ends.
func selectSockets(answers []diagAnswer, proto uint8, sel flowSelector) []diagAnswer {
	var out []diagAnswer
	for _, a := range answers {
		if a.dst.Port() == 0 && proto != ipprotoTCP {
			continue
		}
		if proto == ipprotoTCP && (a.state == tcpListen || a.state == tcpTimeWait || a.state == tcpNewSyn) {
			continue
		}
		if a.dst.Addr().IsUnspecified() {
			continue
		}
		if sel.selects(a.uid, a.dst.Addr(), proto, a.dst.Port()) {
			out = append(out, a)
		}
	}
	return out
}
