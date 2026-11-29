//go:build linux

package execid

import "testing"

func TestProcStartTime(t *testing.T) {
	// comm with spaces and a ')' inside, then fields 3..22.
	line := "1 (start sh) x)) S 0 1 1 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 10\n"
	got, err := procStartTime(line)
	if err != nil || got != "98765" {
		t.Fatalf("procStartTime = %q, %v", got, err)
	}
	if _, err := procStartTime("1 (sh) S 0 1"); err == nil {
		t.Fatal("short line: want error")
	}
	if _, err := procStartTime("garbage"); err == nil {
		t.Fatal("no comm: want error")
	}
}

func TestMakeEpoch(t *testing.T) {
	e, err := makeEpoch("ipc:[4026531839]", "6c2d-boot\n", "98765")
	if err != nil || e != "ipc4026531839/6c2d-boot/98765" {
		t.Fatalf("makeEpoch = %q, %v", e, err)
	}
	a, _ := makeEpoch("ipc:[4026531839]", "boot", "1")
	b, _ := makeEpoch("ipc:[4026531839]", "boot", "2")
	if a == b {
		t.Fatal("a new PID 1 must be a new epoch")
	}
	for _, bad := range [][3]string{{"", "b", "1"}, {"ipc:[1]", "", "1"}, {"ipc:[1]", "b", ""}, {"ipc:[1]", "a/b", "1"}} {
		if e, err := makeEpoch(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("makeEpoch(%q) = %q, want error", bad, e)
		}
	}
}
