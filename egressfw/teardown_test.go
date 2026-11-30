package egressfw

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func TestFlowFilterMatch(t *testing.T) {
	f := FlowFilter{UID: 20001,
		Removed: []Allow{
			{Prefix: pfx("203.0.113.10/32")},                             // whole host
			{Prefix: pfx("198.51.100.0/24"), Proto: ProtoTCP, Port: 443}, // tcp/443 of a network
			{Prefix: pfx("192.0.2.0/24")},                                // a network, narrowed below
			{Prefix: pfx("2001:db8::/64"), Proto: ProtoAny, Port: 53},    // tcp and udp/53
			{Prefix: pfx("::ffff:203.0.113.20/128"), Proto: ProtoUDP, Port: 123},
		},
		Keep: []Allow{{Prefix: pfx("192.0.2.7/32")}},
	}
	cases := []struct {
		dst   string
		proto uint8
		port  uint16
		want  bool
	}{
		{"203.0.113.10", ipprotoTCP, 80, true},
		{"203.0.113.10", 1, 0, true}, // ICMP to a whole-host entry
		{"203.0.113.11", ipprotoTCP, 80, false},
		{"198.51.100.9", ipprotoTCP, 443, true},
		{"198.51.100.9", ipprotoUDP, 443, false},
		{"198.51.100.9", ipprotoTCP, 444, false},
		{"192.0.2.8", ipprotoTCP, 22, true},
		{"192.0.2.7", ipprotoTCP, 22, false}, // still allowed by a kept entry
		{"2001:db8::1", ipprotoUDP, 53, true},
		{"2001:db8::1", ipprotoTCP, 53, true},
		{"2001:db8:1::1", ipprotoTCP, 53, false},
		{"203.0.113.20", ipprotoUDP, 123, true},
		{"::ffff:203.0.113.10", ipprotoTCP, 1, true}, // mapped form of a removed v4 host
	}
	for _, c := range cases {
		if got := f.Match(netip.MustParseAddr(c.dst), c.proto, c.port); got != c.want {
			t.Errorf("%s proto %d port %d: got %v, want %v", c.dst, c.proto, c.port, got, c.want)
		}
	}
}

// ctAttr encodes one attribute; nested ones carry NLA_F_NESTED, as the
// kernel sends them.
func ctAttr(typ uint16, nested bool, val []byte) []byte {
	if nested {
		typ |= nlaFNested
	}
	return appendAttr(nil, typ, val)
}

func ctTupleAttr(dst netip.Addr, proto uint8, dport uint16) []byte {
	var ip []byte
	if dst.Is4() {
		src := netip.MustParseAddr("10.0.0.2").As4()
		d := dst.As4()
		ip = append(ctAttr(1, false, src[:]), ctAttr(ctaIPV4Dst, false, d[:])...)
	} else {
		src := netip.MustParseAddr("fd00::2").As16()
		d := dst.As16()
		ip = append(ctAttr(3, false, src[:]), ctAttr(ctaIPV6Dst, false, d[:])...)
	}
	var sp, dp [2]byte
	binary.BigEndian.PutUint16(sp[:], 40000)
	binary.BigEndian.PutUint16(dp[:], dport)
	pr := ctAttr(ctaProtoNum, false, []byte{proto})
	pr = append(pr, ctAttr(2, false, sp[:])...)
	pr = append(pr, ctAttr(ctaProtoDstPort, false, dp[:])...)
	tuple := append(ctAttr(ctaTupleIP, true, ip), ctAttr(ctaTupleProto, true, pr)...)
	return ctAttr(ctaTupleOrig, true, tuple)
}

// ctDumpMsg is one IPCTNL_MSG_CT_NEW message of a dump.
func ctDumpMsg(seq uint32, flags uint16, dst netip.Addr, proto uint8, dport uint16, mark uint32, id uint32) []byte {
	family := byte(afInet)
	if dst.Is6() {
		family = afInet6
	}
	b := make([]byte, nlmsgHdrLen+nfgenMsgLen)
	b[nlmsgHdrLen] = family
	b = append(b, ctTupleAttr(dst, proto, dport)...)
	b = append(b, ctAttr(ctaTupleOrig+1, true, ctAttr(ctaTupleIP, true, nil))...) // reply tuple: ignored
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], mark)
	b = append(b, ctAttr(ctaMark, false, v[:])...)
	binary.BigEndian.PutUint32(v[:], id)
	b = append(b, ctAttr(ctaID, false, v[:])...)
	putNlmsgHdr(b, uint32(len(b)), ctMsgType, flags, seq)
	return b
}

func nlDone(seq uint32, flags uint16) []byte {
	b := make([]byte, nlmsgHdrLen+4)
	putNlmsgHdr(b, uint32(len(b)), nlmsgDone, flags, seq)
	return b
}

func nlErr(seq uint32, errno int32) []byte {
	b := make([]byte, nlmsgHdrLen+4+nlmsgHdrLen)
	binary.NativeEndian.PutUint32(b[nlmsgHdrLen:], uint32(-errno))
	putNlmsgHdr(b, uint32(len(b)), nlmsgError, 0, seq)
	return b
}

func TestCTDumpRequest(t *testing.T) {
	b := encodeCTDumpRequest(20001, true, 7)
	ne := binary.NativeEndian
	if int(ne.Uint32(b)) != len(b) || ne.Uint16(b[4:]) != 0x101 || ne.Uint16(b[6:]) != nlmFRequest|nlmFDump || ne.Uint32(b[8:]) != 7 {
		t.Fatalf("header % x", b[:16])
	}
	if b[16] != afUnspec || b[17] != 0 {
		t.Fatalf("nfgenmsg % x", b[16:20])
	}
	var marks []uint32
	if err := nlAttrs(b[20:], func(typ uint16, val, _ []byte) error {
		if typ == ctaMark || typ == ctaMarkMask {
			marks = append(marks, binary.BigEndian.Uint32(val))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(marks) != 2 || marks[0] != 20001 || marks[1] != ^uint32(0) {
		t.Fatalf("mark filter %v", marks)
	}
}

func TestCTDecodeSelectDelete(t *testing.T) {
	const seq = 9
	v4, v6 := netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("2001:db8::5")
	var buf []byte
	buf = append(buf, ctDumpMsg(seq, nlmFDump, v4, ipprotoTCP, 443, 20001, 0x11)...)
	buf = append(buf, ctDumpMsg(seq, nlmFDump, v4, ipprotoTCP, 443, 20002, 0x12)...) // another uid: an old kernel ignoring the filter
	buf = append(buf, ctDumpMsg(seq, nlmFDump, netip.MustParseAddr("203.0.113.99"), ipprotoTCP, 443, 20001, 0x13)...)
	buf = append(buf, ctDumpMsg(seq, nlmFDump, v6, ipprotoUDP, 53, 20001, 0x14)...)
	buf = append(buf, ctDumpMsg(seq+1, nlmFDump, v4, ipprotoTCP, 443, 20001, 0x15)...) // stale reply
	buf = append(buf, nlDone(seq, nlmFDump)...)
	entries, done, errno, intr, err := decodeCTMessages(buf, seq)
	if err != nil || !done || errno != 0 || intr {
		t.Fatalf("decode: done %v errno %d intr %v err %v", done, errno, intr, err)
	}
	if len(entries) != 4 {
		t.Fatalf("entries: %d", len(entries))
	}
	f := FlowFilter{UID: 20001, Removed: []Allow{{Prefix: pfx("203.0.113.10/32")}, {Prefix: pfx("2001:db8::/64"), Port: 53}}}
	sel := selectCTEntries(entries, f)
	if len(sel) != 2 || sel[0].dst != v4 || sel[0].dport != 443 || sel[1].dst != v6 || sel[1].proto != ipprotoUDP {
		t.Fatalf("selected %+v", sel)
	}
	del := encodeCTDeleteRequest(sel[0], 10)
	ne := binary.NativeEndian
	if int(ne.Uint32(del)) != len(del) || ne.Uint16(del[4:]) != 0x102 || ne.Uint16(del[6:]) != nlmFRequest|nlmFAck || del[16] != afInet {
		t.Fatalf("delete header % x", del[:20])
	}
	if !bytes.Contains(del, sel[0].tuple) || !bytes.Contains(del, sel[0].id) {
		t.Fatal("the delete must carry the entry's original tuple and id verbatim")
	}
	// The delete's attributes decode back to the same flow.
	back, err := decodeCTEntry(del[nlmsgHdrLen:])
	if err != nil || back.dst != v4 || back.dport != 443 || back.proto != ipprotoTCP {
		t.Fatalf("delete decodes to %+v, %v", back, err)
	}
}

func TestCTDecodeErrors(t *testing.T) {
	const seq = 3
	if _, done, errno, _, err := decodeCTMessages(nlErr(seq, 2), seq); err != nil || !done || errno != 2 {
		t.Fatalf("ENOENT: done %v errno %d err %v", done, errno, err)
	}
	if _, done, errno, _, err := decodeCTMessages(nlErr(seq, 0), seq); err != nil || !done || errno != 0 {
		t.Fatalf("ACK: done %v errno %d err %v", done, errno, err)
	}
	_, _, _, intr, err := decodeCTMessages(append(ctDumpMsg(seq, nlmFDump|nlmFDumpIntr, netip.MustParseAddr("192.0.2.1"), ipprotoTCP, 1, 1, 1), nlDone(seq, nlmFDumpIntr)...), seq)
	if err != nil || !intr {
		t.Fatalf("NLM_F_DUMP_INTR not reported: intr %v err %v", intr, err)
	}
	bad := ctDumpMsg(seq, 0, netip.MustParseAddr("192.0.2.1"), ipprotoTCP, 1, 1, 1)
	binary.NativeEndian.PutUint32(bad, uint32(len(bad)+8))
	if _, _, _, _, err := decodeCTMessages(bad, seq); err == nil || !strings.Contains(err.Error(), "length") {
		t.Fatalf("bad length: %v", err)
	}
	// An entry without an original tuple is malformed.
	noTuple := make([]byte, nlmsgHdrLen+nfgenMsgLen)
	noTuple[nlmsgHdrLen] = afInet
	putNlmsgHdr(noTuple, uint32(len(noTuple)), ctMsgType, 0, seq)
	if _, _, _, _, err := decodeCTMessages(noTuple, seq); err == nil {
		t.Fatal("an entry without a tuple must be an error")
	}
}

func TestSockDumpAndDestroyRequests(t *testing.T) {
	ne := binary.NativeEndian
	d := encodeSockDumpRequest(afInet6, ipprotoTCP, destroyStates, 5)
	if int(ne.Uint32(d)) != len(d) || ne.Uint16(d[4:]) != sockDiagByFamily || ne.Uint16(d[6:]) != nlmFRequest|nlmFDump {
		t.Fatalf("dump header % x", d[:16])
	}
	r := d[nlmsgHdrLen:]
	if r[0] != afInet6 || r[1] != ipprotoTCP || ne.Uint32(r[4:]) != destroyStates || !bytes.Equal(r[8:48], make([]byte, 40)) {
		t.Fatalf("dump request % x", r)
	}
	if destroyStates&(1<<tcpListen) != 0 || destroyStates&(1<<1) == 0 {
		t.Fatalf("states %#x: listeners out, ESTABLISHED in", destroyStates)
	}
	a := diagAnswer{family: afInet}
	for i := range a.id {
		a.id[i] = byte(i + 1)
	}
	x := encodeSockDestroyRequest(a, ipprotoUDP, 6)
	if ne.Uint16(x[4:]) != sockDestroy || ne.Uint16(x[6:]) != nlmFRequest|nlmFAck || x[16] != afInet || x[17] != ipprotoUDP {
		t.Fatalf("destroy header % x", x[:20])
	}
	if !bytes.Equal(x[nlmsgHdrLen+8:nlmsgHdrLen+56], a.id[:]) {
		t.Fatal("the destroy must name the socket by its dumped id, cookie included")
	}
}

func TestSelectSockets(t *testing.T) {
	f := FlowFilter{UID: 20001, Removed: []Allow{{Prefix: pfx("203.0.113.0/24")}}, Keep: []Allow{{Prefix: pfx("203.0.113.7/32")}}}
	sock := func(uid uint32, state uint8, dst string) diagAnswer {
		return diagAnswer{family: afInet, state: state, uid: uid, src: ap("10.0.0.2:40000"), dst: ap(dst)}
	}
	tcp := []diagAnswer{
		sock(20001, 1, "203.0.113.5:443"),  // established to a removed host: destroyed
		sock(20001, 2, "203.0.113.6:80"),   // SYN_SENT: destroyed
		sock(20002, 1, "203.0.113.5:443"),  // another uid
		sock(20001, 1, "203.0.113.7:443"),  // still allowed
		sock(20001, 1, "198.51.100.1:443"), // not removed
		sock(20001, tcpListen, "0.0.0.0:0"),
	}
	got := selectSockets(tcp, ipprotoTCP, f)
	if len(got) != 2 || got[0].dst != ap("203.0.113.5:443") || got[1].dst != ap("203.0.113.6:80") {
		t.Fatalf("tcp: %+v", got)
	}
	udp := []diagAnswer{
		sock(20001, 1, "203.0.113.5:53"), // connected: destroyed
		sock(20001, 7, "0.0.0.0:0"),      // unconnected: no peer
	}
	if got := selectSockets(udp, ipprotoUDP, f); len(got) != 1 || got[0].dst.Port() != 53 {
		t.Fatalf("udp: %+v", got)
	}
}

func TestSweepSelects(t *testing.T) {
	s := Sweep{
		Policed: func(uid uint32) bool { return uid >= 20000 && uid <= 29999 },
		Keep: func(uid uint32) []Allow {
			keep := []Allow{{Prefix: pfx("127.0.0.1/32"), Proto: ProtoTCP, Port: 8788}}
			if uid == 20001 {
				keep = append(keep, Allow{Prefix: pfx("203.0.113.10/32")})
			}
			return keep
		},
	}
	cases := []struct {
		uid   uint32
		dst   string
		proto uint8
		port  uint16
		want  bool
	}{
		{20001, "203.0.113.10", ipprotoTCP, 443, false}, // its allow list
		{20001, "203.0.113.11", ipprotoTCP, 443, true},  // anything else
		{20001, "2001:db8::1", ipprotoUDP, 53, true},
		{20001, "127.0.0.1", ipprotoTCP, 8788, false},  // the proxy
		{20001, "127.0.0.1", ipprotoTCP, 8789, true},   // another loopback port
		{20002, "203.0.113.10", ipprotoTCP, 443, true}, // another uid's pin
		{20002, "127.0.0.1", ipprotoTCP, 8788, false},
		{0, "203.0.113.11", ipprotoTCP, 443, false},     // the server: not policed
		{30000, "203.0.113.11", ipprotoTCP, 443, false}, // outside the range
	}
	for _, c := range cases {
		if got := s.selects(c.uid, netip.MustParseAddr(c.dst), c.proto, c.port); got != c.want {
			t.Errorf("uid %d -> %s/%d:%d: got %v, want %v", c.uid, c.dst, c.proto, c.port, got, c.want)
		}
	}
	if (Sweep{}).selects(20001, netip.MustParseAddr("203.0.113.11"), ipprotoTCP, 1) {
		t.Fatal("a sweep without a policed range selects nothing")
	}
	// The dump of a sweep is not filtered by mark.
	if b := encodeCTDumpRequest(0, false, 1); len(b) != nlmsgHdrLen+nfgenMsgLen {
		t.Fatalf("unfiltered dump carries attributes: % x", b)
	}
}

func TestReachable(t *testing.T) {
	keys := func(l []Allow) string {
		var out []string
		for _, a := range l {
			out = append(out, a.Prefix.String()+"/"+a.Proto.String()+"/"+strconv.Itoa(int(a.Port)))
		}
		return strings.Join(out, " ")
	}
	c := Config{
		LocalTCP: []netip.AddrPort{ap("127.0.0.1:8788"), ap("[::1]:1080")},
		LocalUDP: []netip.AddrPort{ap("127.0.0.1:1080")},
		RelayUDP: []Relay{{Addr: ap("127.0.0.1:40000"), UID: 20001}},
		DNS:      DNS{Mode: DNSResolvers, Resolvers: []netip.AddrPort{ap("127.0.0.11:53")}},
	}
	want := "127.0.0.1/32/tcp/8788 ::1/128/tcp/1080 127.0.0.1/32/udp/1080 127.0.0.1/32/udp/40000 127.0.0.11/32/any/53"
	if got := keys(c.Reachable()); got != want {
		t.Fatalf("resolvers:\n got %s\nwant %s", got, want)
	}
	// Redirect without Stub6: the ruleset refuses IPv6 DNS, so it is not kept.
	c.DNS = DNS{Mode: DNSRedirect, Stub4: ap("127.0.0.1:15353")}
	got := keys(c.Reachable())
	for _, w := range []string{"127.0.0.1/32/tcp/15353", "127.0.0.1/32/udp/15353", "0.0.0.0/0/any/53"} {
		if !strings.Contains(got, w) {
			t.Errorf("redirect: %q lacks %s", got, w)
		}
	}
	if strings.Contains(got, "::/0") {
		t.Errorf("redirect without Stub6 must not keep IPv6 DNS: %q", got)
	}
	sw := Sweep{Policed: func(uint32) bool { return true }, Keep: func(uint32) []Allow { return c.Reachable() }}
	if !sw.selects(20001, netip.MustParseAddr("2001:db8::53"), ipprotoUDP, 53) || sw.selects(20001, netip.MustParseAddr("192.0.2.53"), ipprotoUDP, 53) {
		t.Error("without Stub6 the sweep ends IPv6 DNS flows and keeps IPv4 ones")
	}
	// With Stub6 both families are translated and kept.
	c.DNS.Stub6 = ap("[::1]:15353")
	got = keys(c.Reachable())
	for _, w := range []string{"0.0.0.0/0/any/53", "::/0/any/53", "::1/128/tcp/15353", "::1/128/udp/15353"} {
		if !strings.Contains(got, w) {
			t.Errorf("redirect with Stub6: %q lacks %s", got, w)
		}
	}
	if sw.selects(20001, netip.MustParseAddr("2001:db8::53"), ipprotoUDP, 53) {
		t.Error("with Stub6 the sweep keeps IPv6 DNS flows")
	}
}
