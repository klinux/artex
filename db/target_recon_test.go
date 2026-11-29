package db

import (
	"errors"
	"testing"
)

func TestReconSources(t *testing.T) {
	d, err := Open(scratchDSN(t, "recon_src"))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	// Initially empty (D6).
	if list, err := d.ListReconSources(); err != nil || len(list) != 0 {
		t.Fatalf("initial list: %v %v", list, err)
	}
	if _, err := d.AddReconSource("crt.sh", 443, "certificate transparency", ""); err == nil {
		t.Fatal("a change without an approver was stored")
	}
	a, err := d.AddReconSource("crt.sh", 443, "certificate transparency", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddReconSource("crt.sh", 443, "dup", "bob"); !errors.Is(err, ErrReconSourceExists) {
		t.Fatalf("duplicate: %v", err)
	}
	// The table refuses what the API must never store.
	for _, bad := range []struct {
		host string
		port int
	}{{"*.crt.sh", 443}, {"crt.sh", 0}, {"CRT.SH", 443}, {"10.0.0.0/8", 443}, {"", 443}} {
		if _, err := d.AddReconSource(bad.host, bad.port, "", "alice"); err == nil {
			t.Errorf("stored %q:%d", bad.host, bad.port)
		}
	}
	keys, err := d.ReconSourceKeys()
	if err != nil || len(keys) != 1 || keys["crt.sh:443"] != a.ID {
		t.Fatalf("keys: %v %v", keys, err)
	}
	if _, err := d.RemoveReconSource(a.ID+1000, "bob"); !errors.Is(err, ErrReconSourceNotFound) {
		t.Fatalf("remove unknown: %v", err)
	}
	if _, err := d.RemoveReconSource(a.ID, "bob"); err != nil {
		t.Fatal(err)
	}
	log, err := d.ListReconSourceLog(10)
	if err != nil || len(log) != 2 {
		t.Fatalf("log: %v %v", log, err)
	}
	if log[0].Action != "remove" || log[0].ChangedBy != "bob" || log[0].After != nil || len(log[0].Before) == 0 ||
		log[1].Action != "add" || log[1].ChangedBy != "alice" || log[1].Before != nil || len(log[1].After) == 0 {
		t.Fatalf("log rows: %+v", log)
	}
}
