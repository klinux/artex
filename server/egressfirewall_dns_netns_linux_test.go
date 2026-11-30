//go:build linux

package server

// Netns test of the DNS stub redirect (P3b) against the kernel: the
// taskFirewall with the real nft backend and the real dnsstub, in a user +
// network namespace an unprivileged user can create.
//
//	go test -c -o /tmp/artex-p3b-bin/server.test ./server
//	cd server && ARTEX_NETNS_TEST=1 PATH=/usr/bin:/bin /tmp/artex-p3b-bin/server.test \
//	    -test.run '^TestDNSStubNetns$' -test.v -test.count=1
//
// Inside the namespace: an upstream resolver (the one the stub forwards to)
// and decoy resolvers a task might choose (an address of its own, Docker's
// 127.0.0.11, a pinned host, IPv6). Task uids query with setpriv; every
// answer must come from the upstream through the stub and no decoy may see a
// query of theirs.

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egressfw"
)

const (
	envDnsnsInner   = "ARTEX_DNSNS_INNER"
	envDnsnsHelper  = "ARTEX_DNSNS_HELPER"
	envDnsnsServer  = "ARTEX_DNSNS_SERVER"
	envDnsnsQtype   = "ARTEX_DNSNS_QTYPE"
	dnsnsInnerMark  = "DNSNS-INNER-STARTED"
	dnsnsStub       = "127.0.0.1:15353"
	dnsnsUpstream   = "10.213.0.53"
	dnsnsDecoy      = "10.213.0.99"
	dnsnsPinnedDNS  = "10.213.0.77" // a pinned any-port host that runs a resolver
	dnsnsDocker     = "127.0.0.11"
	dnsnsDecoy6     = "fd00:213::99"
	dnsnsAnswerUp   = "192.0.2.53" // what the upstream answers
	dnsnsAnswerFake = "192.0.2.99" // what every decoy answers
	dnsnsRate       = 200          // kernel cap per uid in the test (packets/s and burst)
	dnsnsFlood      = 3000         // datagrams of the flood
)

// dnsnsRateDrops reads the packets the per-uid DNS limit dropped (the
// counter of the dns_rate rule in policed).
func dnsnsRateDrops(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("nft", "list", "chain", "inet", fwnsTable, "policed").CombinedOutput()
	if err != nil {
		t.Fatalf("nft list chain: %v\n%s", err, out)
	}
	total := 0
	for _, l := range strings.Split(string(out), "\n") {
		if !strings.Contains(l, "@dns_rate") {
			continue
		}
		f := strings.Fields(l[strings.Index(l, "counter packets"):])
		if n, err := strconv.Atoi(f[2]); err == nil {
			total += n
		}
	}
	return total
}

// TestDNSStubNetnsHelper queries ARTEX_DNSNS_SERVER over ARTEX_DNSNS_HELPER
// (udp or tcp) for a.example (A, or ARTEX_DNSNS_QTYPE) and prints
// "ANSWER <ip>", "RCODE <rcode>" or "ERR <err>".
func TestDNSStubNetnsHelper(t *testing.T) {
	network := os.Getenv(envDnsnsHelper)
	if network == "" {
		t.Skip("helper process only")
	}
	if network == "flood" {
		c, err := net.Dial("udp", os.Getenv(envDnsnsServer))
		if err != nil {
			fmt.Println("ERR", err)
			os.Exit(0)
		}
		m := new(dns.Msg)
		m.SetQuestion("flood.example.", dns.TypeA)
		pkt, _ := m.Pack()
		sent, errs := 0, 0
		for i := 0; i < dnsnsFlood; i++ {
			if _, err := c.Write(pkt); err != nil {
				errs++
			} else {
				sent++
			}
		}
		fmt.Printf("ANSWER sent %d, send errors %d\n", sent, errs)
		os.Exit(0)
	}
	if p, ok := strings.CutPrefix(network, "bind-"); ok {
		var err error
		if p == "udp" {
			var pc net.PacketConn
			if pc, err = net.ListenPacket("udp", os.Getenv(envDnsnsServer)); err == nil {
				pc.Close()
			}
		} else {
			var ln net.Listener
			if ln, err = net.Listen("tcp", os.Getenv(envDnsnsServer)); err == nil {
				ln.Close()
			}
		}
		if err != nil {
			fmt.Println("ERR", err)
		} else {
			fmt.Println("ANSWER bound")
		}
		os.Exit(0)
	}
	m := new(dns.Msg)
	qtype := dns.TypeA
	if q := os.Getenv(envDnsnsQtype); q != "" {
		qtype = dns.StringToType[q]
	}
	m.SetQuestion("a.example.", qtype)
	c := &dns.Client{Net: network, Timeout: 1500 * time.Millisecond}
	r, _, err := c.Exchange(m, os.Getenv(envDnsnsServer))
	switch {
	case err != nil:
		fmt.Println("ERR", err)
	case r.Rcode != dns.RcodeSuccess:
		fmt.Println("RCODE", dns.RcodeToString[r.Rcode])
	case len(r.Answer) > 0:
		if a, ok := r.Answer[0].(*dns.A); ok {
			fmt.Println("ANSWER", a.A)
		} else {
			fmt.Println("ANSWER", r.Answer[0])
		}
	default:
		fmt.Println("RCODE empty")
	}
	os.Exit(0)
}

func TestDNSStubNetns(t *testing.T) {
	if os.Getenv(envFwNetns) != "1" {
		t.Skip("set ARTEX_NETNS_TEST=1 to run the network namespace integration test")
	}
	if os.Getenv(envDnsnsInner) == "1" {
		dnsnsInner(t)
		return
	}
	for _, tool := range []string{"unshare", "setpriv", "ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found: %v", tool, err)
		}
	}
	dir, err := os.MkdirTemp("", "artex-dnsns-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "server.test")
	if err := fwnsCopy(os.Args[0], bin); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("unshare", "-r", "--map-auto", "-n", bin, "-test.run", "^TestDNSStubNetns$", "-test.v", "-test.count=1")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, envFwNetns + "=1", envDnsnsInner + "=1", envFwNetnsBin + "=" + bin}
	out, err := cmd.CombinedOutput()
	t.Logf("namespace run:\n%s", out)
	if err != nil {
		if !strings.Contains(string(out), dnsnsInnerMark) {
			t.Skipf("cannot create the user+net namespace here: %v", err)
		}
		t.Fatalf("namespace run failed: %v", err)
	}
	if !strings.Contains(string(out), "--- PASS: TestDNSStubNetns") {
		t.Fatal("inner test did not pass")
	}
}

// dnsnsResolver serves UDP and TCP on addr, answering A a.example with
// answer, and counts the queries.
type dnsnsResolver struct {
	name string
	n    atomic.Int64
}

func dnsnsServe(t *testing.T, name, addr, answer string) *dnsnsResolver {
	t.Helper()
	r := &dnsnsResolver{name: name}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r.n.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + " 60 IN A " + answer)
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: ln, Handler: h}} {
		go func() { _ = s.ActivateAndServe() }()
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	return r
}

// dnsnsQuery runs the helper as uid (setpriv; uid 0: the server itself).
func dnsnsQuery(uid int, network, server, qtype string) string {
	bin := os.Getenv(envFwNetnsBin)
	args := []string{"-test.run", "^TestDNSStubNetnsHelper$"}
	var cmd *exec.Cmd
	if uid == 0 {
		cmd = exec.Command(bin, args...)
	} else {
		id := strconv.Itoa(uid)
		cmd = exec.Command("setpriv", append([]string{"--reuid", id, "--regid", id, "--clear-groups", "--", bin}, args...)...)
	}
	cmd.Env = []string{"PATH=/usr/bin:/bin", envDnsnsHelper + "=" + network, envDnsnsServer + "=" + server, envDnsnsQtype + "=" + qtype}
	out, _ := cmd.CombinedOutput()
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "ANSWER") || strings.HasPrefix(l, "RCODE") || strings.HasPrefix(l, "ERR") {
			return strings.TrimSpace(l)
		}
	}
	return strings.TrimSpace(string(out))
}

type dnsnsLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *dnsnsLog) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}

func (l *dnsnsLog) has(parts ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
next:
	for _, x := range l.lines {
		for _, p := range parts {
			if !strings.Contains(x, p) {
				continue next
			}
		}
		return true
	}
	return false
}

func dnsnsInner(t *testing.T) {
	fmt.Println(dnsnsInnerMark)
	ctx := context.Background()
	fwnsRun(t, "ip", "link", "set", "lo", "up")
	for _, a := range []string{dnsnsUpstream, dnsnsDecoy, dnsnsPinnedDNS} {
		fwnsRun(t, "ip", "addr", "add", a+"/32", "dev", "lo")
	}
	v6 := exec.Command("ip", "-6", "addr", "add", dnsnsDecoy6+"/128", "dev", "lo", "nodad").Run() == nil
	upstream := dnsnsServe(t, "upstream", net.JoinHostPort(dnsnsUpstream, "53"), dnsnsAnswerUp)
	decoys := []*dnsnsResolver{
		dnsnsServe(t, "decoy", net.JoinHostPort(dnsnsDecoy, "53"), dnsnsAnswerFake),
		dnsnsServe(t, "docker", net.JoinHostPort(dnsnsDocker, "53"), dnsnsAnswerFake),
		dnsnsServe(t, "pinned", net.JoinHostPort(dnsnsPinnedDNS, "53"), dnsnsAnswerFake),
	}
	if v6 {
		decoys = append(decoys, dnsnsServe(t, "decoy6", net.JoinHostPort(dnsnsDecoy6, "53"), dnsnsAnswerFake))
	}
	noDecoy := func(when string) {
		t.Helper()
		for _, d := range decoys {
			if n := d.n.Load(); n != 0 {
				t.Errorf("FAIL %s: the %s resolver got %d task quer(y/ies)", when, d.name, n)
			}
		}
	}

	// The server's path: guardian sockets, supervisor, stub (default port
	// 15353 = dnsnsStub); the supervisor is driven by hand (check).
	slog := &dnsnsLog{}
	taskDNSLogf, taskDNSCheck = slog.logf, time.Hour
	defer func() { taskDNSLogf, taskDNSCheck = log.Printf, taskDNSCheckDef }()
	sctx, stop := context.WithCancel(ctx)
	defer stop()
	src := &fakePins{pins: map[pgdb.TargetScopeRef][]*pgdb.TargetPin{}}
	pinned := []*pgdb.TargetPin{pin("ns.example", 0, dnsnsPinnedDNS)}
	if v6 {
		pinned = append(pinned, pin("ns6.example", 0, dnsnsDecoy6))
	}
	src.set(fwTaskA, pinned...)
	fc := &failClosedLog{}
	opts := firewallOptions{
		Enforce:    true,
		Policed:    []egressfw.UIDRange{{First: 20000, Last: 29999}, {First: fwnsUntasked, Last: fwnsUntasked}},
		Untasked:   fwnsUntasked,
		Locals:     func() (tcp, udp []netip.AddrPort) { return nil, nil },
		Resolvers:  []netip.AddrPort{netip.MustParseAddrPort(dnsnsUpstream + ":53")},
		DNSRate:    dnsnsRate,
		DNSBurst:   dnsnsRate,
		Source:     src.source(),
		Backend:    nftBackend(),
		FailClosed: fc.hook,
	}
	d := startTaskDNS(sctx, &opts)
	if d == nil || opts.DNSStub.String() != dnsnsStub || opts.DNSReady() != nil {
		t.Fatalf("stub not started: %s", opts.DNSStub)
	}
	stub6 := opts.DNSStub6.IsValid()
	fw := newTaskFirewall(opts)
	if err := fw.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	if err := fw.ensureScope(ctx, fwTaskA, fwnsUIDA); err != nil {
		t.Fatal(err)
	}
	fwnsNoDrift(t, fw)
	if !strings.Contains(fwnsList(t), "dnat ip to "+dnsnsStub) {
		t.Fatalf("no redirect in the table:\n%s", fwnsList(t))
	}

	check := func(uid int, network, server, qtype, want string) {
		t.Helper()
		got := dnsnsQuery(uid, network, server, qtype)
		if !strings.HasPrefix(got, want) {
			t.Errorf("FAIL uid %d %s %s %s: %q, want %q", uid, network, server, qtype, got, want)
		} else {
			t.Logf("ok   uid %d %s %s %s: %s", uid, network, server, qtype, got)
		}
	}

	t.Log("== every port-53 query of a task uid reaches only the stub")
	before := upstream.n.Load()
	for _, network := range []string{"udp", "tcp"} {
		for _, server := range []string{dnsnsDecoy, dnsnsDocker, dnsnsPinnedDNS, dnsnsUpstream} {
			check(fwnsUIDA, network, net.JoinHostPort(server, "53"), "A", "ANSWER "+dnsnsAnswerUp)
		}
		check(fwnsUIDB, network, net.JoinHostPort(dnsnsDecoy, "53"), "A", "ANSWER "+dnsnsAnswerUp)      // no chain
		check(fwnsUntasked, network, net.JoinHostPort(dnsnsDocker, "53"), "A", "ANSWER "+dnsnsAnswerUp) // untasked
	}
	noDecoy("redirect")
	if got := upstream.n.Load() - before; got != 12 {
		t.Errorf("FAIL the upstream got %d queries through the stub, want 12", got)
	}
	switch {
	case v6 && stub6:
		t.Log("== IPv6 port 53 goes to the IPv6 stub, also to a pinned IPv6 host")
		check(fwnsUIDA, "udp", net.JoinHostPort(dnsnsDecoy6, "53"), "A", "ANSWER "+dnsnsAnswerUp)
		check(fwnsUIDA, "tcp", net.JoinHostPort(dnsnsDecoy6, "53"), "A", "ANSWER "+dnsnsAnswerUp)
		noDecoy("IPv6")
	case v6:
		t.Log("== IPv6 port 53 is refused without an IPv6 stub, also to a pinned IPv6 host")
		check(fwnsUIDA, "udp", net.JoinHostPort(dnsnsDecoy6, "53"), "A", "ERR")
		check(fwnsUIDA, "tcp", net.JoinHostPort(dnsnsDecoy6, "53"), "A", "ERR")
		noDecoy("IPv6")
	default:
		t.Log("no IPv6 in this namespace: IPv6 checks skipped")
	}
	t.Log("== the server is not redirected")
	check(0, "udp", net.JoinHostPort(dnsnsDecoy, "53"), "A", "ANSWER "+dnsnsAnswerFake)
	decoys[0].n.Store(0)

	t.Log("== the stub applies its policy, attributed to the task uid")
	check(fwnsUIDA, "tcp", net.JoinHostPort(dnsnsDecoy, "53"), "AXFR", "RCODE REFUSED")
	check(fwnsUIDA, "udp", net.JoinHostPort(dnsnsDecoy, "53"), "IXFR", "RCODE REFUSED")
	if !slog.has("uid=20001 tcp", "AXFR -> REFUSED (zone transfer)") {
		t.Errorf("FAIL the stub log lacks the attributed refusal: %q", slog.lines)
	}
	if !slog.has("uid=20001 udp", "a.example. A -> NOERROR "+dnsnsAnswerUp) || !slog.has("uid=20002 ", "-> NOERROR") || !slog.has("uid=10001 ", "-> NOERROR") {
		t.Errorf("FAIL the stub log lacks the attributed queries: %q", slog.lines)
	}
	noDecoy("policy")
	fwnsNoDrift(t, fw)
	if err := fw.spawnAllowed(fwnsUIDA); err != nil {
		t.Fatal(err)
	}

	t.Log("== the kernel caps each uid's packets to the stub; another uid is not starved")
	before = upstream.n.Load()
	flood := dnsnsQuery(fwnsUIDA, "flood", net.JoinHostPort(dnsnsDecoy, "53"), "")
	time.Sleep(300 * time.Millisecond)
	dropped := dnsnsRateDrops(t)
	got := upstream.n.Load() - before
	if dropped == 0 || got >= dnsnsFlood {
		t.Errorf("FAIL flood of %d: %s; the limit dropped %d, the upstream got %d", dnsnsFlood, flood, dropped, got)
	} else {
		t.Logf("ok   flood of %d datagrams as uid %d: %s; the kernel limit dropped %d, the upstream got %d", dnsnsFlood, fwnsUIDA, flood, dropped, got)
	}
	check(fwnsUIDB, "udp", net.JoinHostPort(dnsnsDecoy, "53"), "A", "ANSWER "+dnsnsAnswerUp)
	noDecoy("flood")
	fwnsNoDrift(t, fw)      // the rate set's elements are not drift
	time.Sleep(time.Second) // uid A's bucket refills

	t.Log("== the serving loop dies: the port stays held, nothing reaches a resolver, no process starts")
	d.current().Close()
	if opts.DNSReady() == nil {
		t.Fatal("a stopped stub reported ready")
	}
	for _, network := range []string{"bind-udp", "bind-tcp"} {
		if got := dnsnsQuery(fwnsUIDA, network, dnsnsStub, ""); !strings.HasPrefix(got, "ERR") {
			t.Errorf("FAIL uid %d %s %s with the stub down: %q", fwnsUIDA, network, dnsnsStub, got)
		} else {
			t.Logf("ok   uid %d %s %s refused with the stub down: %s", fwnsUIDA, network, dnsnsStub, got)
		}
	}
	before = upstream.n.Load()
	check(fwnsUIDA, "udp", net.JoinHostPort(dnsnsDecoy, "53"), "A", "ERR")
	check(fwnsUIDA, "tcp", net.JoinHostPort(dnsnsDocker, "53"), "A", "ERR")
	noDecoy("stub down")
	if n := upstream.n.Load() - before; n != 0 {
		t.Errorf("FAIL the upstream got %d task queries with the stub down", n)
	}
	if err := fw.spawnAllowed(fwnsUIDA); err == nil || !strings.Contains(err.Error(), "DNS stub") {
		t.Errorf("FAIL a process may start with the stub down: %v", err)
	}

	t.Log("== the supervisor restarts the stub on the held port")
	d.check()
	if err := opts.DNSReady(); err != nil {
		t.Fatalf("not restarted: %v", err)
	}
	if !slog.has("ALERT: the stub stopped") {
		t.Errorf("FAIL no restart alert: %q", slog.lines)
	}
	check(fwnsUIDA, "udp", net.JoinHostPort(dnsnsDecoy, "53"), "A", "ANSWER "+dnsnsAnswerUp)
	check(fwnsUIDA, "tcp", net.JoinHostPort(dnsnsDocker, "53"), "A", "ANSWER "+dnsnsAnswerUp)
	if err := fw.spawnAllowed(fwnsUIDA); err != nil {
		t.Errorf("FAIL restarted, processes still refused: %v", err)
	}
	for _, network := range []string{"bind-udp", "bind-tcp"} {
		if got := dnsnsQuery(fwnsUIDA, network, dnsnsStub, ""); !strings.HasPrefix(got, "ERR") {
			t.Errorf("FAIL uid %d %s %s while the stub runs: %q", fwnsUIDA, network, dnsnsStub, got)
		}
	}
	noDecoy("restarted")

	t.Log("== audit changes no DNS traffic: no stub, no redirect, the task's resolver answers")
	stop()
	aopts := opts
	aopts.Enforce, aopts.DNSStub, aopts.DNSStub6, aopts.DNSReady = false, netip.AddrPort{}, netip.AddrPort{}, nil
	if startTaskDNS(ctx, &aopts) != nil || aopts.DNSStub.IsValid() {
		t.Fatal("audit started a stub")
	}
	audit := newTaskFirewall(aopts)
	if err := audit.reconcile(ctx, "start-up"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fwnsList(t), "dns_redirect") || strings.Contains(fwnsList(t), "dns_rate") {
		t.Fatalf("audit renders a redirect:\n%s", fwnsList(t))
	}
	check(fwnsUIDA, "udp", net.JoinHostPort(dnsnsDecoy, "53"), "A", "ANSWER "+dnsnsAnswerFake)
	check(fwnsUIDA, "tcp", net.JoinHostPort(dnsnsDecoy, "53"), "AXFR", "ANSWER")
}
