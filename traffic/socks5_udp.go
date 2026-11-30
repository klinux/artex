package traffic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

var (
	errSOCKS5UDPShortPacket     = errors.New("short SOCKS5 UDP packet")
	errSOCKS5UDPBadReserved     = errors.New("non-zero SOCKS5 UDP RSV field")
	errSOCKS5UDPFragmented      = errors.New("SOCKS5 UDP fragmentation (FRAG != 0) is not supported")
	errSOCKS5UDPUnsupportedAtyp = errors.New("unsupported SOCKS5 UDP address type (IPv4/domain only)")
	errSOCKS5UDPBadDestination  = errors.New("invalid SOCKS5 UDP destination address or port")
)

var fallbackUDPAssocSeq atomic.Int64

// RawUDPCapture holds one forwarded UDP datagram observed on a SOCKS5 UDP
// ASSOCIATE relay. Each datagram is recorded individually as it arrives with
// no fragmentation reassembly.
type RawUDPCapture struct {
	AssociationID string
	Host          string
	Port          int
	Direction     string // "c2s" | "s2c"
	Timestamp     time.Time
	Payload       []byte
	// Scope is the task or conversation the association's control connection
	// is attributed to (attribution.go); zero when unattributed.
	Scope db.TargetScopeRef
}

// parseSOCKS5UDPHeader parses an RFC 1928 §7 UDP request header.
//
//	+----+------+------+----------+----------+----------+
//	|RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
//	+----+------+------+----------+----------+----------+
//	| 2  |  1   |  1   | Variable |    2     | Variable |
//	+----+------+------+----------+----------+----------+
//
// Fragmentation reassembly is intentionally unsupported: any datagram with
// FRAG != 0 returns errSOCKS5UDPFragmented and must be dropped per RFC 1928 §7.
// P4.1c covers IPv4 destinations (ATYP=0x01) and domain names resolved to IPv4
// (ATYP=0x03); IPv6 (ATYP=0x04) is rejected with errSOCKS5UDPUnsupportedAtyp.
func parseSOCKS5UDPHeader(pkt []byte) (atyp byte, host string, port int, payload []byte, err error) {
	if len(pkt) < 4 {
		return 0, "", 0, nil, errSOCKS5UDPShortPacket
	}
	if pkt[0] != 0x00 || pkt[1] != 0x00 {
		return 0, "", 0, nil, errSOCKS5UDPBadReserved
	}
	if pkt[2] != 0x00 {
		return 0, "", 0, nil, errSOCKS5UDPFragmented
	}
	atyp = pkt[3]
	off := 4
	switch atyp {
	case socks5AtypIPv4:
		if len(pkt) < off+4+2 {
			return atyp, "", 0, nil, errSOCKS5UDPShortPacket
		}
		ip := net.IPv4(pkt[off], pkt[off+1], pkt[off+2], pkt[off+3]).To4()
		if ip == nil || ip.IsUnspecified() {
			return atyp, "", 0, nil, errSOCKS5UDPBadDestination
		}
		host = ip.String()
		off += 4
	case socks5AtypDomain:
		if len(pkt) < off+1 {
			return atyp, "", 0, nil, errSOCKS5UDPShortPacket
		}
		domLen := int(pkt[off])
		off++
		if domLen == 0 || len(pkt) < off+domLen+2 {
			return atyp, "", 0, nil, errSOCKS5UDPShortPacket
		}
		host = strings.TrimSpace(string(pkt[off : off+domLen]))
		if host == "" {
			return atyp, "", 0, nil, errSOCKS5UDPBadDestination
		}
		off += domLen
	default:
		return atyp, "", 0, nil, errSOCKS5UDPUnsupportedAtyp
	}

	port = int(binary.BigEndian.Uint16(pkt[off : off+2]))
	off += 2
	if port <= 0 || port > 65535 {
		return atyp, "", 0, nil, errSOCKS5UDPBadDestination
	}
	return atyp, host, port, pkt[off:], nil
}

// buildSOCKS5UDPPacket wraps an IPv4 upstream reply datagram in an RFC 1928 §7
// UDP header (RSV=0x0000, FRAG=0x00, ATYP=0x01).
func buildSOCKS5UDPPacket(srcIP net.IP, srcPort int, payload []byte) ([]byte, error) {
	ip4 := srcIP.To4()
	if ip4 == nil || srcPort <= 0 || srcPort > 65535 {
		return nil, errSOCKS5UDPBadDestination
	}
	out := make([]byte, 10+len(payload))
	out[0] = 0x00
	out[1] = 0x00
	out[2] = 0x00
	out[3] = socks5AtypIPv4
	copy(out[4:8], ip4)
	binary.BigEndian.PutUint16(out[8:10], uint16(srcPort))
	copy(out[10:], payload)
	return out, nil
}

func (s *socks5Server) newUDPAssociationID(started time.Time) string {
	var n int64
	if s.t != nil {
		n = s.t.seq.Add(1)
	} else {
		n = fallbackUDPAssocSeq.Add(1)
	}
	return fmt.Sprintf("udpa-%d-%04d", started.UnixMilli(), n%10000)
}

// maxObservedUDPDests bounds the destinations of one association remembered
// as already reported to the attributor.
const maxObservedUDPDests = 256

// udpObserveSet decides which datagrams of one association are reported to
// the attributor. A destination is reported at its first datagram and then
// remembered, up to maxObservedUDPDests destinations; once the set is full,
// every datagram to a destination not in it is reported (the audit logger
// folds the repeats), so no datagram ever goes unobserved while the memory
// stays bounded.
type udpObserveSet map[string]struct{}

// shouldObserve reports whether a datagram to dest must be observed, and
// remembers dest while there is room.
func (s udpObserveSet) shouldObserve(dest string) bool {
	if _, seen := s[dest]; seen {
		return false
	}
	if len(s) < maxObservedUDPDests {
		s[dest] = struct{}{}
	}
	return true
}

// The association belongs to the owner of its TCP control connection (attr).
// With attribution on, every datagram's source socket must be owned by that
// uid (datagramOwnerMatches), checked before the source is pinned and again
// for every later datagram: another uid on the same address, or one that
// took over the pinned port, cannot join the association. With a Gate
// installed (gate.go), each datagram's destination is decided for the owner.
func (s *socks5Server) handleUDPAssociate(client net.Conn, reqAtyp byte, reqHost string, reqPort int, attr Attribution, looked bool) {
	// 1. Enforce max concurrent sessions before allocating UDP sockets.
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}

	// 2. Bind client-facing IPv4 UDP relay socket on the TCP local interface IP.
	bindIP := net.IPv4(127, 0, 0, 1)
	if ltcp, ok := client.LocalAddr().(*net.TCPAddr); ok && ltcp != nil {
		if ip4 := ltcp.IP.To4(); ip4 != nil && !ip4.IsUnspecified() {
			bindIP = ip4
		}
	}
	relayConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}
	if !s.trackConn(relayConn) {
		_ = relayConn.Close()
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}
	defer s.untrackConn(relayConn)
	defer relayConn.Close()
	// The relay port accepts only the owner's datagrams, checked by the
	// firewall when they are sent; installed before the reply (relayguard.go).
	releaseRelay, err := s.guardRelay(relayConn, attr, looked)
	if err != nil {
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}
	defer releaseRelay()

	// 3. Bind upstream IPv4 UDP socket for forwarding to verified targets.
	upstreamConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}
	if !s.trackConn(upstreamConn) {
		_ = upstreamConn.Close()
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}
	defer s.untrackConn(upstreamConn)
	defer upstreamConn.Close()

	// Clear handshake deadline and send BND.ADDR + BND.PORT on TCP control conn.
	_ = client.SetDeadline(time.Time{})
	relayAddr := relayConn.LocalAddr().(*net.UDPAddr)
	if err := writeSOCKS5Reply(client, socks5RepSuccess, relayAddr); err != nil {
		return
	}

	// Determine allowed client UDP source IP/port.
	var expectedClientIP net.IP
	expectedClientPort := 0
	if reqAtyp == socks5AtypIPv4 {
		if ip := net.ParseIP(reqHost).To4(); ip != nil && !ip.IsUnspecified() {
			expectedClientIP = ip
		}
		if reqPort > 0 && reqPort <= 65535 {
			expectedClientPort = reqPort
		}
	}
	if expectedClientIP == nil {
		if rtcp, ok := client.RemoteAddr().(*net.TCPAddr); ok && rtcp != nil {
			expectedClientIP = rtcp.IP.To4()
		}
	}

	assocID := s.newUDPAssociationID(time.Now().UTC())

	baseCtx := context.Background()
	if s.cfg.BaseContext != nil {
		if ctx := s.cfg.BaseContext(); ctx != nil {
			baseCtx = ctx
		}
	}
	if looked {
		baseCtx = WithAttribution(baseCtx, attr)
	}
	assocCtx, assocCancel := context.WithCancel(baseCtx)
	var closeOnce sync.Once
	closeAssoc := func() {
		closeOnce.Do(func() {
			assocCancel()
			_ = relayConn.Close()
			_ = upstreamConn.Close()
			_ = client.Close()
		})
	}
	defer closeAssoc()

	// Close association when server stops.
	stopWatchDone := make(chan struct{})
	go func() {
		select {
		case <-s.stop:
			closeAssoc()
		case <-assocCtx.Done():
		}
		close(stopWatchDone)
	}()
	defer func() { <-stopWatchDone }()

	// Idle timer bounds inactive associations.
	var idleTimer *time.Timer
	if s.cfg.UDPIdleTimeout > 0 {
		idleTimer = time.AfterFunc(s.cfg.UDPIdleTimeout, closeAssoc)
		defer idleTimer.Stop()
	}
	touchIdle := func() {
		if idleTimer != nil {
			idleTimer.Reset(s.cfg.UDPIdleTimeout)
		}
	}

	var (
		assocMu       sync.Mutex
		clientUDPAddr *net.UDPAddr
		allowedPeers  = map[string]string{} // resolved "ip:port" -> logical dst host
		datagramCount int
		byteCount     int64
		// flows: the registry handle of each destination's latest admission
		// (flows.go); a revocation closes the association.
		flows = map[string]*flowHandle{}
	)
	defer func() {
		assocMu.Lock()
		hs := flows
		flows = nil
		assocMu.Unlock()
		for _, h := range hs {
			h.release()
		}
	}()

	// consumeBudget reserves one datagram + payload length against the
	// association's bounds. Returns false if either limit would be exceeded.
	consumeBudget := func(payloadLen int) bool {
		assocMu.Lock()
		defer assocMu.Unlock()
		if datagramCount+1 > s.cfg.UDPMaxDatagrams || byteCount+int64(payloadLen) > s.cfg.UDPMaxBytes {
			return false
		}
		datagramCount++
		byteCount += int64(payloadLen)
		return true
	}

	var wg sync.WaitGroup
	wg.Add(3)

	// Goroutine 1: tie association lifetime strictly to the TCP control connection.
	go func() {
		defer wg.Done()
		var discard [64]byte
		for {
			if _, err := client.Read(discard[:]); err != nil {
				closeAssoc()
				return
			}
		}
	}()

	// Goroutine 2: client -> upstream UDP relay (c2s).
	go func() {
		defer wg.Done()
		buf := make([]byte, DefaultSOCKS5UDPMaxDatagramSize)
		observed := udpObserveSet{} // destinations already reported to the attributor
		for {
			n, from, err := relayConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if looked && !s.datagramOwnerMatches(from, relayAddr, attr) {
				continue
			}
			if !s.acceptClientUDPSource(from, expectedClientIP, expectedClientPort, &assocMu, &clientUDPAddr) {
				continue
			}

			_, dstHost, dstPort, payload, err := parseSOCKS5UDPHeader(buf[:n])
			if err != nil {
				// Malformed header, FRAG != 0, or unsupported ATYP: drop datagram.
				continue
			}

			// Copy payload before forwarding/recording so buf can be reused safely.
			payloadCopy := append([]byte(nil), payload...)
			targetAddr := net.JoinHostPort(dstHost, strconv.Itoa(dstPort))
			if looked && observed.shouldObserve(targetAddr) {
				s.t.observe(ConnSOCKSUDP, targetAddr, attr, looked)
			}

			// Enforce per-datagram destination policy (target gate + egress governor)
			// BEFORE forwarding. A denied destination drops that datagram cleanly.
			dstUDPAddr, flow, err := s.resolveAndPaceUDP4(assocCtx, targetAddr, attr, looked, closerFunc(closeAssoc))
			if err != nil {
				continue
			}
			if flow != nil {
				assocMu.Lock()
				old := flows[targetAddr]
				flows[targetAddr] = flow
				assocMu.Unlock()
				if old != nil {
					old.release()
				}
				// Revoked while the datagram was paced: not sent (the
				// revocation closed the association).
				if flow.errFlow() != nil {
					continue
				}
			}

			if !consumeBudget(len(payloadCopy)) {
				closeAssoc()
				return
			}

			assocMu.Lock()
			allowedPeers[dstUDPAddr.String()] = dstHost
			assocMu.Unlock()

			if _, err := upstreamConn.WriteToUDP(payloadCopy, dstUDPAddr); err != nil {
				if assocCtx.Err() != nil {
					return
				}
				continue
			}
			touchIdle()
			s.recordUDPCapture(RawUDPCapture{
				AssociationID: assocID,
				Host:          dstHost,
				Port:          dstPort,
				Direction:     "c2s",
				Timestamp:     time.Now().UTC(),
				Payload:       payloadCopy,
				Scope:         attr.recordScope(),
			})
		}
	}()

	// Goroutine 3: upstream -> client UDP relay (s2c).
	go func() {
		defer wg.Done()
		buf := make([]byte, DefaultSOCKS5UDPMaxDatagramSize)
		for {
			n, from, err := upstreamConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			assocMu.Lock()
			origHost, allowed := allowedPeers[from.String()]
			cli := clientUDPAddr
			assocMu.Unlock()
			if !allowed || cli == nil {
				// Drop unsolicited UDP packets from destinations this association
				// has not sent an allowed datagram to.
				continue
			}

			payloadCopy := append([]byte(nil), buf[:n]...)
			if !consumeBudget(len(payloadCopy)) {
				closeAssoc()
				return
			}

			wrapped, err := buildSOCKS5UDPPacket(from.IP, from.Port, payloadCopy)
			if err != nil {
				continue
			}
			if _, err := relayConn.WriteToUDP(wrapped, cli); err != nil {
				if assocCtx.Err() != nil {
					return
				}
				continue
			}
			touchIdle()
			s.recordUDPCapture(RawUDPCapture{
				AssociationID: assocID,
				Host:          origHost,
				Port:          from.Port,
				Direction:     "s2c",
				Timestamp:     time.Now().UTC(),
				Payload:       payloadCopy,
				Scope:         attr.recordScope(),
			})
		}
	}()

	wg.Wait()
}

// UDPOwnerAttributor is implemented by an Attributor that can name the owner
// of the socket a UDP datagram came from (egressfw.UDPSocketOwner).
type UDPOwnerAttributor interface {
	// UDPOwner returns the uid of the socket that sent a datagram from
	// client to relay (a local relay socket).
	UDPOwner(client, relay netip.AddrPort) (uint32, error)
}

// datagramOwnerMatches reports whether the datagram from `from` was sent by a
// socket of the association's owner. It fails closed: no UDP owner lookup,
// an owner that could not be established for the control connection, or a
// failed lookup refuse the datagram. A refused datagram is reported to the
// attributor as an anomaly. A source port shared by sockets of several uids
// (SO_REUSEADDR) is a failed lookup (egressfw.ErrAmbiguousSocket), so a
// datagram passes only when every socket that could have sent it belongs to
// the association's owner.
func (s *socks5Server) datagramOwnerMatches(from *net.UDPAddr, relay *net.UDPAddr, attr Attribution) bool {
	reject := func(a Attribution) bool {
		a.Reason = "UDP datagram not sent by the association's owner (uid " + strconv.FormatUint(uint64(attr.UID), 10) + "): " + a.Reason
		s.t.observe(ConnSOCKSUDP, relay.String(), a, true)
		return false
	}
	if from == nil || relay == nil {
		return false
	}
	uo, ok := s.t.currentAttributor().(UDPOwnerAttributor)
	if !ok {
		return reject(Attribution{Class: OwnerUnknown, Reason: "no UDP owner lookup is installed"})
	}
	if attr.Class == OwnerUnknown {
		return reject(Attribution{Class: OwnerUnknown, Reason: "the owner of the control connection is unknown"})
	}
	fa, ok1 := netip.AddrFromSlice(from.IP.To4())
	ra, ok2 := netip.AddrFromSlice(relay.IP.To4())
	if !ok1 || !ok2 {
		return reject(Attribution{Class: OwnerUnknown, Reason: "not an IPv4 datagram"})
	}
	uid, err := uo.UDPOwner(netip.AddrPortFrom(fa, uint16(from.Port)), netip.AddrPortFrom(ra, uint16(relay.Port)))
	if err != nil {
		return reject(Attribution{Class: OwnerUnknown, Reason: err.Error()})
	}
	if uid != attr.UID {
		return reject(Attribution{Class: OwnerUnattributed, UID: uid, Reason: "uid " + strconv.FormatUint(uint64(uid), 10)})
	}
	return true
}

func (s *socks5Server) acceptClientUDPSource(from *net.UDPAddr, expectedIP net.IP, expectedPort int, mu *sync.Mutex, pinned **net.UDPAddr) bool {
	if from == nil || from.IP == nil {
		return false
	}
	fromIP4 := from.IP.To4()
	if fromIP4 == nil {
		return false
	}
	if expectedIP != nil && !fromIP4.Equal(expectedIP) {
		return false
	}
	if expectedPort > 0 && from.Port != expectedPort {
		return false
	}
	mu.Lock()
	defer mu.Unlock()
	if *pinned == nil {
		*pinned = &net.UDPAddr{IP: append(net.IP(nil), fromIP4...), Port: from.Port}
		return true
	}
	return (*pinned).IP.Equal(fromIP4) && (*pinned).Port == from.Port
}

// resolveAndPaceUDP4 decides, resolves and paces one datagram's destination.
// With a gate it returns the admission's registry handle (flows.go), whose
// revocation runs closeAssoc.
func (s *socks5Server) resolveAndPaceUDP4(assocCtx context.Context, targetAddr string, attr Attribution, looked bool, closeAssoc io.Closer) (*net.UDPAddr, *flowHandle, error) {
	// 1. Target gate + fresh DNS resolution (IPv4).
	resCtx, resCancel := context.WithTimeout(assocCtx, s.cfg.DialTimeout)
	defer resCancel()
	var dstAddr *net.UDPAddr
	var flow *flowHandle
	var err error
	if g := s.t.currentGate(); gates(g, attr, looked) {
		var a Admission
		if a, err = s.t.admitConn(resCtx, g, ConnSOCKSUDP, attr, looked, targetAddr, false, closeAssoc); err == nil {
			flow = a.handle
			if a.UDP4 == nil {
				err = errSOCKS5UDPBadDestination
			} else {
				dstAddr, err = a.UDP4()
			}
		}
	} else {
		dstAddr, err = s.cfg.ResolveUDP4(resCtx, targetAddr)
	}
	if err != nil {
		flow.release()
		return nil, nil, err
	}
	if dstAddr == nil || dstAddr.IP == nil || dstAddr.IP.To4() == nil || dstAddr.Port <= 0 {
		flow.release()
		return nil, nil, errSOCKS5UDPBadDestination
	}

	// 2. Egress governor (same egress.Do path as HTTP / SOCKS5 TCP / transparent TCP).
	govCtx, govCancel := context.WithTimeout(assocCtx, s.cfg.PaceTimeout)
	defer govCancel()
	targetURL := &url.URL{Scheme: "udp", Host: targetAddr}
	_, err = egress.Do(egress.Current(), govCtx, targetURL, func() (struct{}, error) {
		return struct{}{}, nil
	})
	if err != nil {
		flow.release()
		return nil, nil, err
	}
	return dstAddr, flow, nil
}

func (s *socks5Server) recordUDPCapture(rec RawUDPCapture) {
	if s.cfg.OnRecordUDP != nil {
		s.cfg.OnRecordUDP(rec)
		return
	}
	if s.t != nil && s.t.db != nil {
		if _, err := s.t.RecordRawUDPDatagram(rec, s.cfg.UDPPreviewBytes); err != nil {
			slog.Error("[traffic/socks5-udp] failed to record UDP datagram", "assoc", rec.AssociationID, "dst_host", rec.Host, "dst_port", rec.Port, "err", err)
		}
	}
}
