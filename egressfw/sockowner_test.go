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
	if _, err := udpOwnerFromAnswers([]diagAnswer{ok, ok}, client, relay); err == nil {
		t.Error("two answers accepted")
	}
}
