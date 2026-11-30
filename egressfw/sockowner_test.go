package egressfw

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

func TestEncodeDiagRequest(t *testing.T) {
	ne := binary.NativeEndian
	src := netip.MustParseAddrPort("127.0.0.1:40000")
	dst := netip.MustParseAddrPort("127.0.0.1:8080")
	b, err := encodeDiagRequest(src, dst, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 72 || ne.Uint32(b[0:]) != 72 {
		t.Fatalf("length %d / header %d, want 72", len(b), ne.Uint32(b[0:]))
	}
	if ne.Uint16(b[4:]) != sockDiagByFamily || ne.Uint16(b[6:]) != nlmFRequest || ne.Uint32(b[8:]) != 7 {
		t.Fatalf("header type/flags/seq = %d/%d/%d", ne.Uint16(b[4:]), ne.Uint16(b[6:]), ne.Uint32(b[8:]))
	}
	r := b[16:]
	if r[0] != afInet || r[1] != ipprotoTCP || r[2] != 0 {
		t.Fatalf("family/proto/ext = %d/%d/%d", r[0], r[1], r[2])
	}
	// Ports in network byte order, then src and dst (IPv4 in the first word).
	if binary.BigEndian.Uint16(r[8:]) != 40000 || binary.BigEndian.Uint16(r[10:]) != 8080 {
		t.Fatalf("ports %d -> %d", binary.BigEndian.Uint16(r[8:]), binary.BigEndian.Uint16(r[10:]))
	}
	if [4]byte(r[12:16]) != [4]byte{127, 0, 0, 1} || [4]byte(r[28:32]) != [4]byte{127, 0, 0, 1} {
		t.Fatalf("addresses % x / % x", r[12:28], r[28:44])
	}
	for _, z := range r[16:28] {
		if z != 0 {
			t.Fatalf("IPv4 src not zero-padded: % x", r[12:28])
		}
	}
	if ne.Uint32(r[44:]) != 0 || ne.Uint32(r[48:]) != inetDiagNoCookie || ne.Uint32(r[52:]) != inetDiagNoCookie {
		t.Fatalf("if/cookie = %d/%x/%x", ne.Uint32(r[44:]), ne.Uint32(r[48:]), ne.Uint32(r[52:]))
	}

	// A v4-mapped pair is asked as AF_INET.
	b, err = encodeDiagRequest(netip.MustParseAddrPort("[::ffff:127.0.0.1]:1"), netip.MustParseAddrPort("127.0.0.1:2"), 1)
	if err != nil || b[16] != afInet {
		t.Fatalf("v4-mapped: family %d, err %v", b[16], err)
	}
	b, err = encodeDiagRequest(netip.MustParseAddrPort("[::1]:1"), netip.MustParseAddrPort("[::1]:2"), 1)
	if err != nil || b[16] != afInet6 {
		t.Fatalf("v6: family %d, err %v", b[16], err)
	}
	if [16]byte(b[16+12:16+28]) != netip.MustParseAddr("::1").As16() {
		t.Fatalf("v6 src % x", b[16+12:16+28])
	}

	for _, bad := range [][2]netip.AddrPort{
		{netip.MustParseAddrPort("127.0.0.1:1"), netip.MustParseAddrPort("[::1]:2")},
		{{}, netip.MustParseAddrPort("127.0.0.1:2")},
		{netip.MustParseAddrPort("[fe80::1%lo]:1"), netip.MustParseAddrPort("[fe80::2%lo]:2")},
	} {
		if _, err := encodeDiagRequest(bad[0], bad[1], 1); err == nil {
			t.Errorf("%s -> %s encoded", bad[0], bad[1])
		}
	}
}

// diagMsg builds one netlink message carrying an inet_diag_msg.
func diagMsg(seq uint32, family, state uint8, src, dst netip.AddrPort, uid, inode uint32) []byte {
	ne := binary.NativeEndian
	b := make([]byte, 16+72)
	ne.PutUint32(b[0:], uint32(len(b)))
	ne.PutUint16(b[4:], sockDiagByFamily)
	ne.PutUint32(b[8:], seq)
	p := b[16:]
	p[0], p[1] = family, state
	if family == afInet6 {
		src = netip.AddrPortFrom(netip.AddrFrom16(src.Addr().As16()), src.Port())
		dst = netip.AddrPortFrom(netip.AddrFrom16(dst.Addr().As16()), dst.Port())
	}
	putSockID(p[4:], src, dst)
	ne.PutUint32(p[64:], uid)
	ne.PutUint32(p[68:], inode)
	return b
}

func errMsg(seq uint32, code int32) []byte {
	ne := binary.NativeEndian
	b := make([]byte, 16+4+16)
	ne.PutUint32(b[0:], uint32(len(b)))
	ne.PutUint16(b[4:], nlmsgError)
	ne.PutUint32(b[8:], seq)
	ne.PutUint32(b[16:], uint32(code))
	return b
}

func TestDecodeDiagReply(t *testing.T) {
	src := netip.MustParseAddrPort("127.0.0.1:40000")
	dst := netip.MustParseAddrPort("127.0.0.1:8080")
	owner := func(buf []byte, seq uint32) (uint32, error) {
		ans, _, err := decodeDiagReply(buf, seq)
		if err != nil {
			return 0, err
		}
		return ownerFromAnswers(ans, src, dst)
	}

	if uid, err := owner(diagMsg(3, afInet, 1, src, dst, 20001, 99), 3); err != nil || uid != 20001 {
		t.Fatalf("established v4: %d, %v", uid, err)
	}
	// A dual-stack socket answers as AF_INET6 with v4-mapped addresses.
	if uid, err := owner(diagMsg(3, afInet6, 1, src, dst, 20002, 99), 3); err != nil || uid != 20002 {
		t.Fatalf("established v4-mapped: %d, %v", uid, err)
	}
	if _, err := owner(errMsg(3, -2), 3); !errors.Is(err, ErrNoSocket) {
		t.Fatalf("ENOENT: %v", err)
	}
	if _, err := owner(errMsg(3, -13), 3); err == nil || errors.Is(err, ErrNoSocket) {
		t.Fatalf("EACCES must be an error other than no-socket: %v", err)
	}
	// A stale message of another request is skipped; the matching one counts.
	stale := append(diagMsg(2, afInet, 1, src, dst, 0, 1), diagMsg(3, afInet, 1, src, dst, 20003, 5)...)
	if uid, err := owner(stale, 3); err != nil || uid != 20003 {
		t.Fatalf("stale then match: %d, %v", uid, err)
	}
	// Fail closed on everything that is not exactly the connected client socket.
	for name, buf := range map[string][]byte{
		"listener":     diagMsg(3, afInet, 10, netip.MustParseAddrPort("0.0.0.0:40000"), netip.MustParseAddrPort("0.0.0.0:0"), 20001, 9),
		"listen state": diagMsg(3, afInet, 10, src, dst, 20001, 9),
		"time-wait":    diagMsg(3, afInet, 6, src, dst, 0, 0),
		"syn-recv":     diagMsg(3, afInet, 12, src, dst, 0, 0),
		"other tuple":  diagMsg(3, afInet, 1, src, netip.MustParseAddrPort("127.0.0.1:8081"), 20001, 9),
		"orphan":       diagMsg(3, afInet, 4, src, dst, 0, 0),
		"two answers":  append(diagMsg(3, afInet, 1, src, dst, 20001, 9), diagMsg(3, afInet, 1, src, dst, 20002, 10)...),
		"only stale":   diagMsg(2, afInet, 1, src, dst, 20001, 9),
		"truncated":    diagMsg(3, afInet, 1, src, dst, 20001, 9)[:40],
		"empty":        nil,
	} {
		if uid, err := owner(buf, 3); err == nil {
			t.Errorf("%s: resolved to uid %d", name, uid)
		}
	}
	// A bad length field is an error, not a loop or a panic.
	bad := diagMsg(3, afInet, 1, src, dst, 1, 1)
	binary.NativeEndian.PutUint32(bad[0:], 4)
	if _, _, err := decodeDiagReply(bad, 3); err == nil {
		t.Error("length below the header accepted")
	}
	binary.NativeEndian.PutUint32(bad[0:], 1000)
	if _, _, err := decodeDiagReply(bad, 3); err == nil {
		t.Error("length past the buffer accepted")
	}
}

func TestUDPOwnerFromAnswersFailsClosed(t *testing.T) {
	client := netip.MustParseAddrPort("127.0.0.1:40000")
	relay := netip.MustParseAddrPort("127.0.0.1:50000")
	ok := diagAnswer{state: 7, src: client, dst: netip.MustParseAddrPort("0.0.0.0:0"), uid: 20001, inode: 9}
	if uid, err := udpOwnerFromAnswers([]diagAnswer{ok}, client, relay); err != nil || uid != 20001 {
		t.Fatalf("ok: %d %v", uid, err)
	}
	wild := ok
	wild.src = netip.MustParseAddrPort("0.0.0.0:40000")
	conn := ok
	conn.state, conn.dst = 1, relay
	for _, a := range []diagAnswer{wild, conn} {
		if _, err := udpOwnerFromAnswers([]diagAnswer{a}, client, relay); err != nil {
			t.Errorf("%+v: %v", a, err)
		}
	}
	bad := map[string]func(*diagAnswer){
		"other port":          func(a *diagAnswer) { a.src = netip.MustParseAddrPort("127.0.0.1:40001") },
		"other address":       func(a *diagAnswer) { a.src = netip.MustParseAddrPort("127.0.0.2:40000") },
		"connected elsewhere": func(a *diagAnswer) { a.dst = netip.MustParseAddrPort("127.0.0.1:1") },
		"orphan":              func(a *diagAnswer) { a.inode = 0 },
		"odd state":           func(a *diagAnswer) { a.state = 10 },
	}
	for name, mut := range bad {
		a := ok
		mut(&a)
		if _, err := udpOwnerFromAnswers([]diagAnswer{a}, client, relay); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := udpOwnerFromAnswers(nil, client, relay); err == nil {
		t.Error("no answer accepted")
	}
	if uid, err := udpOwnerFromAnswers([]diagAnswer{ok, ok}, client, relay); err != nil || uid != 20001 {
		t.Errorf("two sockets of one uid: %d %v", uid, err)
	}
}

// TestUDPOwnerDecision is the P3d decision on the candidates of a source
// port: every candidate must be of one uid, which the caller then compares
// with the association's owner.
func TestUDPOwnerDecision(t *testing.T) {
	client := netip.MustParseAddrPort("127.0.0.1:40000")
	relay := netip.MustParseAddrPort("127.0.0.1:50000")
	const own, foreign = 20001, 20002
	sock := func(uid uint32, src string) diagAnswer {
		return diagAnswer{family: afInet, state: 7, src: netip.MustParseAddrPort(src), dst: netip.MustParseAddrPort("0.0.0.0:0"), uid: uid, inode: uid}
	}
	v6 := func(uid uint32, src string, v6only bool) diagAnswer {
		a := sock(uid, src)
		a.family, a.v6only = afInet6, v6only
		a.src = netip.AddrPortFrom(a.src.Addr().Unmap(), a.src.Port())
		return a
	}
	for _, c := range []struct {
		name    string
		answers []diagAnswer
		uid     uint32
		err     error // nil: resolves to uid
	}{
		{"0 candidates", nil, 0, ErrNoSocket},
		{"only another address", []diagAnswer{sock(foreign, "127.0.0.2:40000")}, 0, ErrNoSocket},
		{"1 own", []diagAnswer{sock(own, "127.0.0.1:40000")}, own, nil},
		{"1 foreign", []diagAnswer{sock(foreign, "127.0.0.1:40000")}, foreign, nil},
		{"2 same uid", []diagAnswer{sock(own, "127.0.0.1:40000"), sock(own, "0.0.0.0:40000")}, own, nil},
		{"2 different uids (SO_REUSEADDR)", []diagAnswer{sock(own, "127.0.0.1:40000"), sock(foreign, "127.0.0.1:40000")}, 0, ErrAmbiguousSocket},
		{"own specific, foreign wildcard", []diagAnswer{sock(own, "127.0.0.1:40000"), sock(foreign, "0.0.0.0:40000")}, 0, ErrAmbiguousSocket},
		{"foreign dual-stack ::", []diagAnswer{sock(own, "127.0.0.1:40000"), v6(foreign, "[::]:40000", false)}, 0, ErrAmbiguousSocket},
		{"foreign v4-mapped", []diagAnswer{sock(own, "127.0.0.1:40000"), v6(foreign, "[::ffff:127.0.0.1]:40000", false)}, 0, ErrAmbiguousSocket},
		{"foreign IPv6-only ::", []diagAnswer{sock(own, "127.0.0.1:40000"), v6(foreign, "[::]:40000", true)}, own, nil},
		{"foreign on another IPv6 address", []diagAnswer{sock(own, "127.0.0.1:40000"), v6(foreign, "[::1]:40000", false)}, own, nil},
		{"own and a foreign orphan", []diagAnswer{sock(own, "127.0.0.1:40000"), func() diagAnswer { a := sock(foreign, "0.0.0.0:40000"); a.inode = 0; return a }()}, 0, ErrNoSocket},
		{"dump answered another port", []diagAnswer{sock(own, "127.0.0.1:40000"), sock(own, "127.0.0.1:40001")}, 0, errors.New("malformed")},
	} {
		uid, err := udpOwnerFromAnswers(c.answers, client, relay)
		switch {
		case c.err == nil && (err != nil || uid != c.uid):
			t.Errorf("%s: %d %v, want uid %d", c.name, uid, err, c.uid)
		case c.err != nil && err == nil:
			t.Errorf("%s: resolved to uid %d", c.name, uid)
		case c.err != nil && (c.err == ErrNoSocket || c.err == ErrAmbiguousSocket) && !errors.Is(err, c.err):
			t.Errorf("%s: %v, want %v", c.name, err, c.err)
		}
	}
	// An IPv6 source: IPv4 sockets are no candidates.
	c6 := netip.MustParseAddrPort("[::1]:40000")
	if uid, err := udpOwnerFromAnswers([]diagAnswer{sock(foreign, "0.0.0.0:40000"), v6(own, "[::1]:40000", true)}, c6, netip.MustParseAddrPort("[::1]:50000")); err != nil || uid != own {
		t.Errorf("IPv6 source: %d %v", uid, err)
	}
}

func TestEncodeUDPDumpRequest(t *testing.T) {
	ne := binary.NativeEndian
	b, err := encodeUDPDumpRequest(afInet6, 40000, 9)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 72 || ne.Uint32(b[0:]) != 72 || ne.Uint16(b[4:]) != sockDiagByFamily || ne.Uint32(b[8:]) != 9 {
		t.Fatalf("header % x", b[:16])
	}
	if f := ne.Uint16(b[6:]); f != nlmFRequest|nlmFDump {
		t.Fatalf("flags %#x, want NLM_F_REQUEST|NLM_F_DUMP", f)
	}
	r := b[16:]
	if r[0] != afInet6 || r[1] != ipprotoUDP || ne.Uint32(r[4:]) != ^uint32(0) {
		t.Fatalf("family/proto/states %d/%d/%#x", r[0], r[1], ne.Uint32(r[4:]))
	}
	if binary.BigEndian.Uint16(r[8:]) != 40000 || binary.BigEndian.Uint16(r[10:]) != 0 {
		t.Fatalf("sport/dport %d/%d", binary.BigEndian.Uint16(r[8:]), binary.BigEndian.Uint16(r[10:]))
	}
	for _, z := range r[12:48] {
		if z != 0 {
			t.Fatalf("addresses/interface not zero: % x", r[12:48])
		}
	}
	for _, bad := range []struct {
		family uint8
		port   uint16
	}{{afInet, 0}, {3, 1}} {
		if _, err := encodeUDPDumpRequest(bad.family, bad.port, 1); err == nil {
			t.Errorf("family %d port %d accepted", bad.family, bad.port)
		}
	}
}

// withAttr appends one rtattr to the last message of buf and fixes its length.
func withAttr(buf []byte, atype uint16, data []byte) []byte {
	ne := binary.NativeEndian
	a := make([]byte, (4+len(data)+3)&^3)
	ne.PutUint16(a[0:], uint16(4+len(data)))
	ne.PutUint16(a[2:], atype)
	copy(a[4:], data)
	buf = append(buf, a...)
	ne.PutUint32(buf[0:], uint32(len(buf)))
	return buf
}

func doneMsg(seq uint32) []byte {
	ne := binary.NativeEndian
	b := make([]byte, 16+4)
	ne.PutUint32(b[0:], uint32(len(b)))
	ne.PutUint16(b[4:], nlmsgDone)
	ne.PutUint32(b[8:], seq)
	return b
}

func TestDecodeUDPDump(t *testing.T) {
	src := netip.MustParseAddrPort("0.0.0.0:40000")
	none := netip.MustParseAddrPort("0.0.0.0:0")
	// A dump is not done with its first answers, only with NLMSG_DONE.
	ans, done, err := decodeDiagMessages(diagMsg(4, afInet, 7, src, none, 20001, 1), 4)
	if err != nil || done || len(ans) != 1 {
		t.Fatalf("first part: %d answers, done %t, %v", len(ans), done, err)
	}
	v6only := withAttr(diagMsg(4, afInet6, 7, src, none, 20002, 2), inetDiagSKV6Only, []byte{1})
	dual := withAttr(withAttr(diagMsg(4, afInet6, 7, src, none, 20003, 3), 8 /* SHUTDOWN */, []byte{0}), inetDiagSKV6Only, []byte{0})
	ans, done, err = decodeDiagMessages(append(append(v6only, dual...), doneMsg(4)...), 4)
	if err != nil || !done || len(ans) != 2 {
		t.Fatalf("last part: %d answers, done %t, %v", len(ans), done, err)
	}
	if !ans[0].v6only || ans[1].v6only || ans[0].uid != 20002 || ans[1].uid != 20003 {
		t.Fatalf("answers %+v", ans)
	}
	for name, buf := range map[string][]byte{
		"attribute past the message": func() []byte {
			b := withAttr(diagMsg(4, afInet6, 7, src, none, 1, 1), inetDiagSKV6Only, []byte{1})
			binary.NativeEndian.PutUint16(b[16+72:], 64)
			return b
		}(),
		"empty v6only": withAttr(diagMsg(4, afInet6, 7, src, none, 1, 1), inetDiagSKV6Only, nil),
		// NLM_F_DUMP_INTR: the table changed during the dump, so the answer
		// set may be incomplete (review of #29).
		"dump interrupted on an answer": func() []byte {
			b := diagMsg(4, afInet, 7, src, none, 20001, 1)
			binary.NativeEndian.PutUint16(b[6:], nlmFDumpIntr|0x2 /* NLM_F_MULTI */)
			return b
		}(),
		"dump interrupted on done": func() []byte {
			b := append(diagMsg(4, afInet, 7, src, none, 20001, 1), doneMsg(4)...)
			off := len(b) - len(doneMsg(4))
			binary.NativeEndian.PutUint16(b[off+6:], nlmFDumpIntr|0x2)
			return b
		}(),
		"truncated attribute": append(diagMsg(4, afInet6, 7, src, none, 1, 1), 1, 2),
	} {
		if name == "truncated attribute" {
			binary.NativeEndian.PutUint32(buf[0:], uint32(len(buf)))
		}
		if _, _, err := decodeDiagMessages(buf, 4); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, err := decodeDiagMessages(errMsg(4, -22), 4); err == nil {
		t.Error("EINVAL accepted")
	}
}

// TestSourceOwnerDecision: the DNS stub's attribution takes any peer, and
// refuses to guess between uids like the UDP owner check.
func TestSourceOwnerDecision(t *testing.T) {
	client := netip.MustParseAddrPort("10.0.0.5:40000")
	const own, foreign = 20001, 20002
	sock := func(uid uint32, state uint8, src, dst string) diagAnswer {
		return diagAnswer{family: afInet, state: state, src: netip.MustParseAddrPort(src), dst: netip.MustParseAddrPort(dst), uid: uid, inode: uid}
	}
	for _, c := range []struct {
		name    string
		proto   uint8
		answers []diagAnswer
		uid     uint32
		err     error
	}{
		{"udp connected to the resolver it chose", ipprotoUDP, []diagAnswer{sock(own, 1, "10.0.0.5:40000", "8.8.8.8:53")}, own, nil},
		{"udp unconnected wildcard", ipprotoUDP, []diagAnswer{sock(own, 7, "0.0.0.0:40000", "0.0.0.0:0")}, own, nil},
		{"udp two uids", ipprotoUDP, []diagAnswer{sock(own, 1, "10.0.0.5:40000", "8.8.8.8:53"), sock(foreign, 7, "0.0.0.0:40000", "0.0.0.0:0")}, 0, ErrAmbiguousSocket},
		{"udp none", ipprotoUDP, []diagAnswer{sock(own, 7, "10.0.0.6:40000", "0.0.0.0:0")}, 0, ErrNoSocket},
		{"udp orphan skipped", ipprotoUDP, []diagAnswer{func() diagAnswer { a := sock(foreign, 7, "0.0.0.0:40000", "0.0.0.0:0"); a.inode = 0; return a }(), sock(own, 1, "10.0.0.5:40000", "8.8.8.8:53")}, own, nil},
		{"tcp established", ipprotoTCP, []diagAnswer{sock(own, 1, "10.0.0.5:40000", "9.9.9.9:53")}, own, nil},
		{"tcp listener and timewait skipped", ipprotoTCP, []diagAnswer{sock(foreign, 10, "0.0.0.0:40000", "0.0.0.0:0"), sock(0, 6, "10.0.0.5:40000", "1.1.1.1:53"), sock(own, 1, "10.0.0.5:40000", "9.9.9.9:53")}, own, nil},
		{"tcp wildcard is no client", ipprotoTCP, []diagAnswer{sock(own, 1, "0.0.0.0:40000", "9.9.9.9:53")}, 0, ErrNoSocket},
		{"tcp two uids", ipprotoTCP, []diagAnswer{sock(own, 1, "10.0.0.5:40000", "9.9.9.9:53"), sock(foreign, 1, "10.0.0.5:40000", "1.1.1.1:53")}, 0, ErrAmbiguousSocket},
		{"other port skipped", ipprotoTCP, []diagAnswer{sock(foreign, 1, "10.0.0.5:40001", "9.9.9.9:53"), sock(own, 1, "10.0.0.5:40000", "9.9.9.9:53")}, own, nil},
	} {
		uid, err := sourceOwnerFromAnswers(c.answers, c.proto, client)
		switch {
		case c.err == nil && (err != nil || uid != c.uid):
			t.Errorf("%s: %d %v, want uid %d", c.name, uid, err, c.uid)
		case c.err != nil && !errors.Is(err, c.err):
			t.Errorf("%s: %d %v, want %v", c.name, uid, err, c.err)
		}
	}
	if _, err := SourceOwner("icmp", client); err == nil {
		t.Error("unknown network accepted")
	}
	if _, err := encodeDumpRequest(afInet, 1, 40000, 1); err == nil {
		t.Error("protocol 1 accepted")
	}
}
