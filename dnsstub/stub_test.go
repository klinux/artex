package dnsstub

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// upstream is a fake resolver: it answers every A query with 192.0.2.1 and
// counts the queries it got, per protocol.
type upstream struct {
	addr     netip.AddrPort
	udp, tcp atomic.Int64
	big      bool // answer with enough records to need TCP
}

func startUpstream(t *testing.T) *upstream { return startUpstreamBig(t, false) }

func startUpstreamBig(t *testing.T, big bool) *upstream {
	t.Helper()
	u := &upstream{big: big}
	var (
		pc  *net.UDPConn
		ln  *net.TCPListener
		err error
	)
	for try := 0; ; try++ {
		if pc, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
			t.Fatal(err)
		}
		u.addr = pc.LocalAddr().(*net.UDPAddr).AddrPort()
		if ln, err = net.ListenTCP("tcp", net.TCPAddrFromAddrPort(u.addr)); err == nil {
			break
		}
		pc.Close()
		if try == 9 {
			t.Fatal(err)
		}
	}
	handler := func(counter *atomic.Int64) dns.HandlerFunc {
		return func(w dns.ResponseWriter, r *dns.Msg) {
			counter.Add(1)
			m := new(dns.Msg)
			m.SetReply(r)
			n := 1
			if u.big {
				n = 60
			}
			for i := 0; i < n; i++ {
				rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN A 192.0.2.%d", r.Question[0].Name, i+1))
				m.Answer = append(m.Answer, rr)
			}
			if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP && u.big {
				m.Answer, m.Truncated = nil, true // does not fit: retry over TCP
			}
			_ = w.WriteMsg(m)
		}
	}
	us := &dns.Server{PacketConn: pc, Handler: handler(&u.udp)}
	ts := &dns.Server{Listener: ln, Handler: handler(&u.tcp)}
	go func() { _ = us.ActivateAndServe() }()
	go func() { _ = ts.ActivateAndServe() }()
	t.Cleanup(func() { _ = us.Shutdown(); _ = ts.Shutdown() })
	time.Sleep(20 * time.Millisecond)
	return u
}

type logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *logs) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}

func (l *logs) has(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, x := range l.lines {
		if strings.Contains(x, s) {
			return true
		}
	}
	return false
}

func startStub(t *testing.T, cfg Config) (*Stub, *logs) {
	t.Helper()
	l := &logs{}
	if cfg.Logf == nil {
		cfg.Logf = l.logf
	}
	if !cfg.Listen4.IsValid() {
		cfg.Listen4 = netip.MustParseAddrPort("127.0.0.1:0")
	}
	s, err := Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, l
}

func query(t *testing.T, network string, stub netip.AddrPort, m *dns.Msg) *dns.Msg {
	t.Helper()
	c := &dns.Client{Net: network, Timeout: 2 * time.Second}
	r, _, err := c.Exchange(m, stub.String())
	if err != nil {
		t.Fatalf("%s query: %v", network, err)
	}
	return r
}

func aQuery(name string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	return m
}

func TestForwardsUDPAndTCP(t *testing.T) {
	up := startUpstream(t)
	s, l := startStub(t, Config{Upstreams: []netip.AddrPort{up.addr},
		Owner: func(string, netip.AddrPort) (uint32, error) { return 20001, nil }})
	for _, network := range []string{"udp", "tcp"} {
		r := query(t, network, s.Addr4(), aQuery("a.example"))
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "192.0.2.1" {
			t.Fatalf("%s: %v", network, r)
		}
	}
	if up.udp.Load() != 1 || up.tcp.Load() != 1 {
		t.Fatalf("upstream got udp %d tcp %d: each protocol forwarded on its own", up.udp.Load(), up.tcp.Load())
	}
	if !l.has("uid=20001 udp") || !l.has("a.example. A -> NOERROR 192.0.2.1") {
		t.Fatalf("log: %q", l.lines)
	}
}

// TestTruncatedPassedThrough: a large answer is truncated over UDP, and the
// client gets it whole over TCP (also through the stub).
func TestTruncatedPassedThrough(t *testing.T) {
	up := startUpstreamBig(t, true)
	if r := query(t, "udp", up.addr, aQuery("big.example")); !r.Truncated {
		t.Fatalf("direct: not truncated")
	}
	s, _ := startStub(t, Config{Upstreams: []netip.AddrPort{up.addr}})
	if r := query(t, "udp", s.Addr4(), aQuery("big.example")); !r.Truncated {
		t.Fatalf("udp answer not truncated: %d records", len(r.Answer))
	}
	if r := query(t, "tcp", s.Addr4(), aQuery("big.example")); r.Truncated || len(r.Answer) != 60 {
		t.Fatalf("tcp answer: truncated %v, %d records", r.Truncated, len(r.Answer))
	}
}

func TestPolicyRefusals(t *testing.T) {
	up := startUpstream(t)
	s, l := startStub(t, Config{Upstreams: []netip.AddrPort{up.addr}})
	axfr := new(dns.Msg)
	axfr.SetAxfr("target.example.")
	if r := query(t, "tcp", s.Addr4(), axfr); r.Rcode != dns.RcodeRefused {
		t.Errorf("AXFR: %s", dns.RcodeToString[r.Rcode])
	}
	ixfr := new(dns.Msg)
	ixfr.SetQuestion("target.example.", dns.TypeIXFR)
	if r := query(t, "udp", s.Addr4(), ixfr); r.Rcode != dns.RcodeRefused {
		t.Errorf("IXFR: %s", dns.RcodeToString[r.Rcode])
	}
	upd := new(dns.Msg)
	upd.SetUpdate("target.example.")
	if r := query(t, "udp", s.Addr4(), upd); r.Rcode != dns.RcodeNotImplemented {
		t.Errorf("UPDATE: %s", dns.RcodeToString[r.Rcode])
	}
	two := aQuery("a.example")
	two.Question = append(two.Question, dns.Question{Name: "b.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	if r := query(t, "udp", s.Addr4(), two); r.Rcode != dns.RcodeFormatError {
		t.Errorf("two questions: %s", dns.RcodeToString[r.Rcode])
	}
	if up.udp.Load()+up.tcp.Load() != 0 {
		t.Fatalf("a refused query reached the upstream (%d udp, %d tcp)", up.udp.Load(), up.tcp.Load())
	}
	if !l.has("(zone transfer)") {
		t.Fatalf("log: %q", l.lines)
	}
	// A response sent to the stub gets no answer.
	resp := aQuery("a.example")
	resp.Response = true
	c := &dns.Client{Net: "udp", Timeout: 300 * time.Millisecond}
	if _, _, err := c.Exchange(resp, s.Addr4().String()); err == nil {
		t.Error("a response was answered")
	}
}

// TestRateLimitPerOwner: the bucket is per uid; another uid is not starved.
func TestRateLimitPerOwner(t *testing.T) {
	up := startUpstream(t)
	var uid atomic.Uint32
	uid.Store(20001)
	s, l := startStub(t, Config{Upstreams: []netip.AddrPort{up.addr}, Rate: 0.001, Burst: 3,
		Owner: func(string, netip.AddrPort) (uint32, error) { return uid.Load(), nil }})
	var codes []int
	for i := 0; i < 5; i++ {
		codes = append(codes, query(t, "udp", s.Addr4(), aQuery("a.example")).Rcode)
	}
	want := []int{0, 0, 0, dns.RcodeRefused, dns.RcodeRefused}
	if fmt.Sprint(codes) != fmt.Sprint(want) {
		t.Fatalf("rcodes %v, want %v", codes, want)
	}
	uid.Store(20002)
	if r := query(t, "udp", s.Addr4(), aQuery("a.example")); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("another uid: %s", dns.RcodeToString[r.Rcode])
	}
	if !l.has("uid=20001 udp") || !l.has("(rate limited)") {
		t.Fatalf("log: %q", l.lines)
	}
}

// TestUnattributedShareABucket: unattributed queries share one bucket, so
// varied source ports or addresses earn no fresh burst.
func TestUnattributedShareABucket(t *testing.T) {
	up := startUpstream(t)
	s, l := startStub(t, Config{Upstreams: []netip.AddrPort{up.addr}, Rate: 0.001, Burst: 1,
		Owner: func(string, netip.AddrPort) (uint32, error) { return 0, errors.New("unknown") }})
	if r := query(t, "udp", s.Addr4(), aQuery("a.example")); r.Rcode != dns.RcodeSuccess {
		t.Fatal(dns.RcodeToString[r.Rcode])
	}
	// Another source port of the same address shares the bucket.
	if r := query(t, "udp", s.Addr4(), aQuery("a.example")); r.Rcode != dns.RcodeRefused {
		t.Fatalf("second query from 127.0.0.1: %s", dns.RcodeToString[r.Rcode])
	}
	if !l.has("uid=? udp") {
		t.Fatalf("log: %q", l.lines)
	}
}

func TestUpstreamDownServFail(t *testing.T) {
	dead, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	addr := dead.LocalAddr().(*net.UDPAddr).AddrPort()
	dead.Close()
	up := startUpstream(t)
	s, _ := startStub(t, Config{Upstreams: []netip.AddrPort{addr}, Timeout: 300 * time.Millisecond})
	if r := query(t, "udp", s.Addr4(), aQuery("a.example")); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("all upstreams down: %s", dns.RcodeToString[r.Rcode])
	}
	// The next upstream is tried.
	s2, _ := startStub(t, Config{Upstreams: []netip.AddrPort{addr, up.addr}, Timeout: 300 * time.Millisecond})
	if r := query(t, "udp", s2.Addr4(), aQuery("a.example")); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("second upstream: %s", dns.RcodeToString[r.Rcode])
	}
}

func TestStartRefusals(t *testing.T) {
	up := startUpstream(t)
	for name, cfg := range map[string]Config{
		"not loopback": {Listen4: netip.MustParseAddrPort("192.0.2.1:5353"), Upstreams: []netip.AddrPort{up.addr}},
		"ipv6 as ipv4": {Listen4: netip.MustParseAddrPort("[::1]:5353"), Upstreams: []netip.AddrPort{up.addr}},
		"bad listen6":  {Listen4: netip.MustParseAddrPort("127.0.0.1:0"), Listen6: netip.MustParseAddrPort("[2001:db8::1]:53"), Upstreams: []netip.AddrPort{up.addr}},
	} {
		if s, err := Start(cfg); err == nil {
			s.Close()
			t.Errorf("%s: started", name)
		}
	}
	// A busy port.
	s, _ := startStub(t, Config{Upstreams: []netip.AddrPort{up.addr}})
	if s2, err := Start(Config{Listen4: s.Addr4(), Upstreams: []netip.AddrPort{up.addr}, Logf: func(string, ...any) {}}); err == nil {
		s2.Close()
		t.Error("a busy port started")
	}
}

// TestNoUpstream: no resolver (or only the stub itself, a loop) is closed,
// not broken: the stub runs and answers SERVFAIL.
func TestNoUpstream(t *testing.T) {
	for _, self := range []bool{false, true} {
		cfg := Config{Listen4: netip.MustParseAddrPort("127.0.0.1:0")}
		if self {
			cfg.Listen4 = netip.MustParseAddrPort("127.0.0.1:25353")
			cfg.Upstreams = []netip.AddrPort{cfg.Listen4}
		}
		s, l := startStub(t, cfg)
		if r := query(t, "udp", s.Addr4(), aQuery("a.example")); r.Rcode != dns.RcodeServerFailure {
			t.Fatalf("self %v: %s", self, dns.RcodeToString[r.Rcode])
		}
		if !l.has("no upstream resolver") {
			t.Fatalf("log: %q", l.lines)
		}
	}
}

// TestPortHeld: while the stub runs, its port cannot be bound by anyone
// else, also with SO_REUSEADDR semantics of the Go defaults.
func TestPortHeld(t *testing.T) {
	up := startUpstream(t)
	s, _ := startStub(t, Config{Upstreams: []netip.AddrPort{up.addr}})
	if pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(s.Addr4())); err == nil {
		pc.Close()
		t.Fatal("bound the stub's UDP port")
	}
	if pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: int(s.Addr4().Port())}); err == nil {
		pc.Close()
		t.Fatal("bound the stub's UDP port on the wildcard")
	}
	if ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(s.Addr4())); err == nil {
		ln.Close()
		t.Fatal("bound the stub's TCP port")
	}
	if err := s.Healthy(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s.Healthy() == nil {
		t.Fatal("closed stub healthy")
	}
}

func TestIPv6Optional(t *testing.T) {
	up := startUpstream(t)
	s, _ := startStub(t, Config{Listen6: netip.MustParseAddrPort("[::1]:0"), Upstreams: []netip.AddrPort{up.addr}})
	if !s.Addr6().IsValid() {
		t.Skip("no IPv6 loopback here")
	}
	if r := query(t, "udp", s.Addr6(), aQuery("a.example")); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("v6: %s", dns.RcodeToString[r.Rcode])
	}
}

func TestLogRateLimited(t *testing.T) {
	up := startUpstream(t)
	s, l := startStub(t, Config{Upstreams: []netip.AddrPort{up.addr}, LogRate: 2})
	for i := 0; i < 6; i++ {
		query(t, "udp", s.Addr4(), aQuery("a.example"))
	}
	l.mu.Lock()
	n := 0
	for _, x := range l.lines {
		if strings.Contains(x, "a.example.") {
			n++
		}
	}
	l.mu.Unlock()
	if n > 4 { // two per second, the loop may straddle a second
		t.Fatalf("%d query lines logged with LogRate 2", n)
	}
}

// TestBucketsBounded: the bucket map never holds more than maxBuckets,
// even when every bucket is recent.
func TestBucketsBounded(t *testing.T) {
	up := startUpstream(t)
	s, _ := startStub(t, Config{Upstreams: []netip.AddrPort{up.addr}})
	for i := 0; i < maxBuckets*2+7; i++ {
		s.allow(fmt.Sprintf("uid %d", 20000+i))
		s.mu.Lock()
		n := len(s.buckets)
		s.mu.Unlock()
		if n > maxBuckets {
			t.Fatalf("%d buckets after %d keys", n, i+1)
		}
	}
	// The most recent key survived the evictions.
	s.mu.Lock()
	_, ok := s.buckets[fmt.Sprintf("uid %d", 20000+maxBuckets*2+6)]
	s.mu.Unlock()
	if !ok {
		t.Fatal("the latest bucket was evicted")
	}
}

// TestGuardianHoldsPort: a caller keeping a duplicate of the sockets holds
// the port while a Stub stops, and a new Stub serves the same port.
func TestGuardianHoldsPort(t *testing.T) {
	up := startUpstream(t)
	guard, err := Bind(netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	start := func() *Stub {
		k, err := guard.Dup()
		if err != nil {
			t.Fatal(err)
		}
		s, err := Start(Config{Sockets4: k, Upstreams: []netip.AddrPort{up.addr}, Logf: func(string, ...any) {}})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := start()
	if s.Addr4() != guard.Addr {
		t.Fatalf("addr %s, guard %s", s.Addr4(), guard.Addr)
	}
	if r := query(t, "udp", s.Addr4(), aQuery("a.example")); r.Rcode != dns.RcodeSuccess {
		t.Fatal(dns.RcodeToString[r.Rcode])
	}
	s.Close()
	if pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(guard.Addr)); err == nil {
		pc.Close()
		t.Fatal("UDP port free after the stub stopped")
	}
	if ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(guard.Addr)); err == nil {
		ln.Close()
		t.Fatal("TCP port free after the stub stopped")
	}
	s2 := start()
	defer s2.Close()
	for _, network := range []string{"udp", "tcp"} {
		if r := query(t, network, guard.Addr, aQuery("a.example")); r.Rcode != dns.RcodeSuccess {
			t.Fatalf("restarted %s: %s", network, dns.RcodeToString[r.Rcode])
		}
	}
}

// TestListenerFailureReported: sockets closed under a running Stub (its
// serving loop dies) make Healthy report the failure.
func TestListenerFailureReported(t *testing.T) {
	up := startUpstream(t)
	k, err := Bind(netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	l := &logs{}
	s, err := Start(Config{Sockets4: k, Upstreams: []netip.AddrPort{up.addr}, Logf: l.logf})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	k.UDP.Close()
	deadline := time.Now().Add(3 * time.Second)
	for s.Healthy() == nil {
		if time.Now().After(deadline) {
			t.Fatal("a dead listener is reported healthy")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !l.has("ALERT: listener") {
		t.Fatalf("log: %q", l.lines)
	}
}
