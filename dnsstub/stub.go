// Package dnsstub is the ARTEX DNS stub (design 5.6, P3b): the only resolver
// a task executor uid reaches. With per-task isolation the egress firewall
// translates every port-53 packet of a policed uid (UDP and TCP, whatever
// resolver the tool chose: nuclei, httpx and bbot carry their own lists,
// Docker's 127.0.0.11 included) to the stub on loopback, which forwards it
// to the container's resolvers (/etc/resolv.conf).
//
// Policy (D2: DNS exfiltration through the resolvers stays a residual risk):
//
//   - Forward only. A query is relayed as one message to the first upstream
//     that answers, over the protocol it came in on (a truncated UDP answer
//     is passed through, and the client retries over TCP, which is
//     redirected to the stub too). Nothing the stub sees widens the
//     firewall: answers never become allow entries (D3), and no exemption
//     applies here (D7).
//   - Refused: zone transfers (AXFR, IXFR: a multi-message stream the stub
//     does not relay), opcodes other than QUERY (NOTIMP), a message with
//     other than one question (FORMERR), responses sent to it (dropped),
//     and a client over its rate (REFUSED).
//   - Rate limit per client: the executor uid when the kernel attributes the
//     source socket (egressfw.SourceOwner), else the source address. A
//     token bucket, generous enough for bbot's volume.
//   - Log (uid when known, qname, qtype, rcode, answers), rate limited, with
//     a count of the lines left out.
//
// Attribution is for logging and rate limiting only: nothing is decided on
// it. The stub keeps its sockets for the life of the process and binds them
// without SO_REUSEADDR, so no task uid can bind its port while it runs.
package dnsstub

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	defaultRate    = 500 // queries per second per client
	defaultBurst   = 1000
	defaultTimeout = 4 * time.Second
	defaultLogRate = 20 // query log lines per second
	maxBuckets     = 4096
	bucketIdle     = time.Minute
	tcpIdle        = 8 * time.Second
	tcpQueries     = 128
)

// Config configures a Stub.
type Config struct {
	// Listen4 is the IPv4 loopback address (required). Port 0 picks one
	// (tests); UDP and TCP share the port.
	Listen4 netip.AddrPort
	// Listen6, when valid, is the IPv6 loopback address. Optional: when it
	// cannot be bound (no IPv6 in the container) the stub serves IPv4 only
	// and Addr6 is invalid.
	Listen6 netip.AddrPort
	// Upstreams are the resolvers queries are forwarded to, tried in order.
	// The stub's own addresses are left out (no loop).
	Upstreams []netip.AddrPort
	// Owner attributes a query to the uid of its source socket
	// (egressfw.SourceOwner). nil or an error: unattributed.
	Owner func(network string, client netip.AddrPort) (uint32, error)
	// Rate and Burst are the token bucket per client (defaults 500/s, 1000).
	Rate  float64
	Burst int
	// Timeout bounds one upstream exchange (default 4 s).
	Timeout time.Duration
	// LogRate caps the query log lines per second (default 20; negative:
	// no query log).
	LogRate int
	// Logf logs (default log.Printf).
	Logf func(format string, args ...any)
}

// Stub is a running DNS stub.
type Stub struct {
	cfg       Config
	upstreams []netip.AddrPort
	addr4     netip.AddrPort
	addr6     netip.AddrPort
	servers   []*dns.Server
	closed    atomic.Bool
	failure   atomic.Value // error: a listener stopped serving

	mu      sync.Mutex
	buckets map[string]*bucket

	logMu      sync.Mutex
	logSecond  int64
	logLines   int
	suppressed int
}

type bucket struct {
	tokens float64
	last   time.Time
}

// Start binds the stub's sockets and serves them. It fails when the IPv4
// address cannot be bound (busy port, not loopback). Without an upstream it
// runs and answers SERVFAIL.
func Start(cfg Config) (*Stub, error) {
	if cfg.Rate <= 0 {
		cfg.Rate = defaultRate
	}
	if cfg.Burst <= 0 {
		cfg.Burst = defaultBurst
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.LogRate == 0 {
		cfg.LogRate = defaultLogRate
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	if a := cfg.Listen4.Addr(); !cfg.Listen4.IsValid() || !a.Is4() || !a.IsLoopback() {
		return nil, fmt.Errorf("dns stub: %s is not an IPv4 loopback address", cfg.Listen4)
	}
	if cfg.Listen6.IsValid() && (!cfg.Listen6.Addr().Is6() || !cfg.Listen6.Addr().IsLoopback()) {
		return nil, fmt.Errorf("dns stub: %s is not the IPv6 loopback address", cfg.Listen6)
	}
	s := &Stub{cfg: cfg, buckets: map[string]*bucket{}}
	for _, u := range cfg.Upstreams {
		u = netip.AddrPortFrom(u.Addr().Unmap(), u.Port())
		if !u.IsValid() || u == cfg.Listen4 || (cfg.Listen6.IsValid() && u == cfg.Listen6) {
			continue // the stub itself: a loop
		}
		s.upstreams = append(s.upstreams, u)
	}
	if len(s.upstreams) == 0 {
		// Closed, not broken: every query gets SERVFAIL.
		cfg.Logf("[dns-stub] no upstream resolver (check /etc/resolv.conf): the tasks get no DNS")
	}
	var err error
	if s.addr4, err = s.listen(cfg.Listen4); err != nil {
		s.Close()
		return nil, err
	}
	if cfg.Listen6.IsValid() {
		if s.addr6, err = s.listen(cfg.Listen6); err != nil {
			cfg.Logf("[dns-stub] %v; IPv6 DNS is refused to the tasks", err)
			s.addr6 = netip.AddrPort{}
		}
	}
	return s, nil
}

// listen binds UDP then TCP on the same port and serves both.
func (s *Stub) listen(ap netip.AddrPort) (netip.AddrPort, error) {
	var (
		pc    *net.UDPConn
		ln    *net.TCPListener
		bound netip.AddrPort
		err   error
	)
	// Port 0 (tests): the UDP port the kernel picks may be busy in TCP; try
	// another.
	for try := 0; ; try++ {
		if pc, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap)); err != nil {
			return netip.AddrPort{}, fmt.Errorf("dns stub: bind udp %s: %w", ap, err)
		}
		bound = pc.LocalAddr().(*net.UDPAddr).AddrPort()
		bound = netip.AddrPortFrom(bound.Addr().Unmap(), bound.Port())
		if ln, err = net.ListenTCP("tcp", net.TCPAddrFromAddrPort(bound)); err == nil {
			break
		}
		pc.Close()
		if ap.Port() != 0 || try == 9 {
			return netip.AddrPort{}, fmt.Errorf("dns stub: bind tcp %s: %w", bound, err)
		}
	}
	h := dns.HandlerFunc(s.serve)
	udp := &dns.Server{PacketConn: pc, Handler: h}
	tcp := &dns.Server{Listener: ln, Handler: h, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
		IdleTimeout: func() time.Duration { return tcpIdle }, MaxTCPQueries: tcpQueries}
	for _, srv := range []*dns.Server{udp, tcp} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		s.servers = append(s.servers, srv)
		go func(srv *dns.Server) {
			err := srv.ActivateAndServe()
			if !s.closed.Load() {
				if err == nil {
					err = errors.New("stopped")
				}
				s.failure.CompareAndSwap(nil, fmt.Errorf("dns stub %s: %w", bound, err))
				s.cfg.Logf("[dns-stub] ALERT: listener %s stopped: %v", bound, err)
			}
		}(srv)
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			return netip.AddrPort{}, fmt.Errorf("dns stub: %s did not start", bound)
		}
	}
	return bound, nil
}

// Addr4 is the bound IPv4 address.
func (s *Stub) Addr4() netip.AddrPort { return s.addr4 }

// Addr6 is the bound IPv6 address; invalid when IPv6 is not served.
func (s *Stub) Addr6() netip.AddrPort { return s.addr6 }

// Healthy is nil while every listener serves.
func (s *Stub) Healthy() error {
	if s == nil {
		return errors.New("dns stub not started")
	}
	if s.closed.Load() {
		return errors.New("dns stub closed")
	}
	if err, _ := s.failure.Load().(error); err != nil {
		return err
	}
	return nil
}

// Close stops the stub.
func (s *Stub) Close() error {
	if s == nil || s.closed.Swap(true) {
		return nil
	}
	var errs []error
	for _, srv := range s.servers {
		if err := srv.Shutdown(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Stub) serve(w dns.ResponseWriter, r *dns.Msg) {
	network, client := "udp", netip.AddrPort{}
	switch a := w.RemoteAddr().(type) {
	case *net.UDPAddr:
		client = a.AddrPort()
	case *net.TCPAddr:
		network, client = "tcp", a.AddrPort()
	}
	if r.Response {
		return // not a query: no answer, no amplification
	}
	client = netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
	who, key := "uid=?", "src "+client.Addr().String()
	if s.cfg.Owner != nil {
		if uid, err := s.cfg.Owner(network, client); err == nil {
			who, key = fmt.Sprintf("uid=%d", uid), fmt.Sprintf("uid %d", uid)
		}
	}
	resp, note := s.decide(r, key, network)
	if resp == nil {
		resp = new(dns.Msg)
		resp.SetRcode(r, dns.RcodeServerFailure)
	}
	s.logQuery(who, network, client, r, resp, note)
	_ = w.WriteMsg(resp)
}

// decide applies the policy and forwards; note says why a query was not
// forwarded.
func (s *Stub) decide(r *dns.Msg, key, network string) (*dns.Msg, string) {
	refuse := func(rcode int, why string) (*dns.Msg, string) {
		m := new(dns.Msg)
		m.SetRcode(r, rcode)
		return m, why
	}
	if r.Opcode != dns.OpcodeQuery {
		return refuse(dns.RcodeNotImplemented, "opcode "+dns.OpcodeToString[r.Opcode])
	}
	if len(r.Question) != 1 {
		return refuse(dns.RcodeFormatError, fmt.Sprintf("%d questions", len(r.Question)))
	}
	if t := r.Question[0].Qtype; t == dns.TypeAXFR || t == dns.TypeIXFR {
		return refuse(dns.RcodeRefused, "zone transfer")
	}
	if !s.allow(key) {
		return refuse(dns.RcodeRefused, "rate limited")
	}
	c := &dns.Client{Net: network, Timeout: s.cfg.Timeout}
	var last error
	for _, u := range s.upstreams {
		resp, _, err := c.Exchange(r, u.String())
		if err == nil && resp != nil {
			return resp, ""
		}
		last = err
	}
	return nil, fmt.Sprintf("upstream: %v", last)
}

// allow takes a token from key's bucket.
func (s *Stub) allow(key string) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[key]
	if b == nil {
		if len(s.buckets) >= maxBuckets {
			for k, o := range s.buckets {
				if now.Sub(o.last) > bucketIdle {
					delete(s.buckets, k)
				}
			}
		}
		b = &bucket{tokens: float64(s.cfg.Burst), last: now}
		s.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * s.cfg.Rate
	if b.tokens > float64(s.cfg.Burst) {
		b.tokens = float64(s.cfg.Burst)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (s *Stub) logQuery(who, network string, client netip.AddrPort, r, resp *dns.Msg, note string) {
	if s.cfg.LogRate < 0 {
		return
	}
	now := time.Now().Unix()
	s.logMu.Lock()
	if now != s.logSecond {
		if s.suppressed > 0 {
			s.cfg.Logf("[dns-stub] %d query log line(s) left out", s.suppressed)
		}
		s.logSecond, s.logLines, s.suppressed = now, 0, 0
	}
	if s.logLines >= s.cfg.LogRate {
		s.suppressed++
		s.logMu.Unlock()
		return
	}
	s.logLines++
	s.logMu.Unlock()
	q := "-"
	if len(r.Question) > 0 {
		q = r.Question[0].Name + " " + dns.TypeToString[r.Question[0].Qtype]
	}
	line := fmt.Sprintf("[dns-stub] %s %s %s %s -> %s", who, network, client, q, dns.RcodeToString[resp.Rcode])
	if ans := answers(resp); ans != "" {
		line += " " + ans
	}
	if note != "" {
		line += " (" + note + ")"
	}
	s.cfg.Logf("%s", line)
}

// answers summarises the answer section (at most four records).
func answers(m *dns.Msg) string {
	var out []string
	for i, rr := range m.Answer {
		if i == 4 {
			out = append(out, fmt.Sprintf("+%d", len(m.Answer)-4))
			break
		}
		switch v := rr.(type) {
		case *dns.A:
			out = append(out, v.A.String())
		case *dns.AAAA:
			out = append(out, v.AAAA.String())
		case *dns.CNAME:
			out = append(out, "CNAME "+v.Target)
		default:
			out = append(out, dns.TypeToString[rr.Header().Rrtype])
		}
	}
	return strings.Join(out, ", ")
}
