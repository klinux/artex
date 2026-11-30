package server

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

var _ traffic.RelayGuard = firewallRelayGuard{}

const (
	relayOwn4  = "add element inet artex_egress relay_own4 { "
	relayPort4 = "add element inet artex_egress relay_port4 { "
)

// SOCKS5 UDP relay bindings: installed and removed as one transaction each,
// kept by full renders, released only by their own association, and removed
// with their uid.
func TestFirewallRelayBindings(t *testing.T) {
	for _, enforce := range []bool{true, false} { // audit binds too
		ctx := context.Background()
		fw, k, src, _ := testFirewall(t, enforce)
		src.active = []firewallScope{{UID: 20001, Scope: fwTaskA}, {UID: 20002, Scope: fwTaskB}}
		if err := fw.reconcile(ctx, "start-up"); err != nil {
			t.Fatal(err)
		}
		r1 := netip.MustParseAddrPort("127.0.0.1:40001")
		r2 := netip.MustParseAddrPort("127.0.0.1:40002")
		rel1, err := fw.openRelay(ctx, 20001, r1)
		if err != nil {
			t.Fatal(err)
		}
		s := k.last()
		if !strings.Contains(s, relayOwn4+"127.0.0.1 . 40001 . 20001 }") || !strings.Contains(s, relayPort4+"127.0.0.1 . 40001 }") ||
			!strings.Contains(s, "add element inet artex_egress generation") {
			t.Fatalf("enforce=%v open:\n%s", enforce, s)
		}
		rel2, err := fw.openRelay(ctx, 20002, r2)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(k.last(), relayOwn4+"127.0.0.1 . 40001 . 20001, 127.0.0.1 . 40002 . 20002 }") {
			t.Fatalf("second open renders the full list:\n%s", k.last())
		}
		if d, _ := fw.check(ctx); len(d) != 0 {
			t.Fatalf("drift %v", d)
		}
		// A full render (reconcile, watchdog) carries the live bindings.
		if err := fw.reconcile(ctx, "periodic"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(k.last(), "elements = { 127.0.0.1 . 40001 . 20001, 127.0.0.1 . 40002 . 20002 }") {
			t.Fatalf("reconcile lost the relays:\n%s", k.last())
		}
		// Close: only that binding goes; a second call does nothing.
		rel1(ctx)
		if s := k.last(); strings.Contains(s, "40001") || !strings.Contains(s, relayOwn4+"127.0.0.1 . 40002 . 20002 }") {
			t.Fatalf("close:\n%s", s)
		}
		n := k.count()
		rel1(ctx)
		if k.count() != n {
			t.Fatal("a second release rendered again")
		}
		// The port handed to a later association: the old release keeps it.
		rel2b, err := fw.openRelay(ctx, 20001, r2)
		if err != nil {
			t.Fatal(err)
		}
		n = k.count()
		rel2(ctx)
		if k.count() != n || fw.relays[r2].uid != 20001 {
			t.Fatalf("a stale release removed the new binding: %+v", fw.relays)
		}
		// The uid is closed (release): its relay bindings go in the same
		// transaction as its chain.
		if err := fw.removeUID(ctx, 20001); err != nil {
			t.Fatal(err)
		}
		if s := k.last(); !strings.Contains(s, "delete chain inet artex_egress t20001") || !strings.Contains(s, "flush set inet artex_egress relay_own4") || strings.Contains(s, relayOwn4) {
			t.Fatalf("uid removal:\n%s", s)
		}
		if len(fw.relays) != 0 {
			t.Fatalf("relays left: %+v", fw.relays)
		}
		n = k.count()
		rel2b(ctx)
		if k.count() != n {
			t.Fatal("release after the uid removal rendered again")
		}
		if d, _ := fw.check(ctx); len(d) != 0 {
			t.Fatalf("drift %v", d)
		}
	}
}

// A binding that cannot be installed is an error (the association is
// refused) in audit too; a failed removal is left to the reconciliation.
func TestFirewallRelayFailures(t *testing.T) {
	for _, enforce := range []bool{true, false} {
		ctx := context.Background()
		fw, k, _, _ := testFirewall(t, enforce)
		if err := fw.reconcile(ctx, "start-up"); err != nil {
			t.Fatal(err)
		}
		r := netip.MustParseAddrPort("127.0.0.1:40001")
		k.fail = func(s string) bool { return strings.Contains(s, "relay_own4") }
		if _, err := fw.openRelay(ctx, 20001, r); err == nil {
			t.Fatalf("enforce=%v: a failed install must refuse", enforce)
		}
		if len(fw.relays) != 0 {
			t.Fatalf("failed install recorded: %+v", fw.relays)
		}
		if _, err := (firewallRelayGuard{fw: fw}).RelayPortOpened(20001, r); err == nil {
			t.Fatal("the guard must refuse")
		}
		// A relay the ruleset refuses (not loopback) is refused too.
		k.fail = nil
		if _, err := fw.openRelay(ctx, 20001, netip.MustParseAddrPort("10.0.0.1:40001")); err == nil {
			t.Fatal("non-loopback relay accepted")
		}
		rel, err := fw.openRelay(ctx, 20001, r)
		if err != nil {
			t.Fatal(err)
		}
		k.fail = func(string) bool { return true }
		rel(ctx)
		k.fail = nil
		if len(fw.relays) != 0 || !fw.dirty {
			t.Fatalf("failed removal: relays %+v dirty %v", fw.relays, fw.dirty)
		}
		if _, err := fw.check(ctx); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(k.last(), "40001") {
			t.Fatalf("the reconciliation kept the removed relay:\n%s", k.last())
		}
	}
}
