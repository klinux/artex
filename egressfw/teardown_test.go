package egressfw

import (
	"bytes"
	"encoding/binary"
	"net/netip"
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
	b := encodeCTDumpRequest(20001, 7)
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
