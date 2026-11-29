package db

import "testing"

// hardeningState returns name -> enabled of the [hardening] rows.
func hardeningState(t *testing.T, d *DB) map[string]bool {
	t.Helper()
	rows, err := d.Query(`SELECT name, enabled FROM intercept_rules WHERE name LIKE '[hardening]%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		var on bool
		if err := rows.Scan(&name, &on); err != nil {
			t.Fatal(err)
		}
		out[name] = on
	}
	return out
}

func resetHardeningSeed(t *testing.T, d *DB, dropRows bool) {
	t.Helper()
	if _, err := d.Exec(`DELETE FROM settings WHERE key = $1`, settingHardeningSeed); err != nil {
		t.Fatal(err)
	}
	if dropRows {
		if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name LIKE '[hardening]%'`); err != nil {
			t.Fatal(err)
		}
	}
}

// Fresh install: rules on. Existing install without rows: rules present but
// off. Existing rows (operator applied or edited them): untouched. Re-running
// never duplicates a rule.
func TestSeedHardeningRules(t *testing.T) {
	d := openTargetDB(t)
	before := hardeningState(t, d)
	t.Cleanup(func() {
		resetHardeningSeed(t, d, true)
		for _, r := range hardeningRules {
			on, ok := before[r.Name]
			if !ok {
				continue
			}
			if _, err := d.Exec(`INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, r.Name, on, r.Priority, r.MatchTarget, r.MatchType, r.Pattern, r.Action, r.Message, r.TimeoutEnabled, r.TimeoutSeconds, r.TimeoutAction); err != nil {
				t.Error(err)
			}
		}
		_ = d.SetSetting(settingHardeningSeed, "done")
	})

	check := func(label string, want bool) {
		t.Helper()
		got := hardeningState(t, d)
		if len(got) != len(hardeningRules) {
			t.Fatalf("%s: %d [hardening] rows, want %d", label, len(got), len(hardeningRules))
		}
		for name, on := range got {
			if on != want {
				t.Errorf("%s: %q enabled=%v, want %v", label, name, on, want)
			}
		}
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name LIKE '[hardening]%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != len(hardeningRules) {
			t.Errorf("%s: %d rows, want %d (duplicates?)", label, n, len(hardeningRules))
		}
	}

	resetHardeningSeed(t, d, true)
	if err := d.seedHardeningRules(true); err != nil {
		t.Fatal(err)
	}
	check("fresh install", true)

	resetHardeningSeed(t, d, true)
	if err := d.seedHardeningRules(false); err != nil {
		t.Fatal(err)
	}
	check("existing install, no rows", false)

	// Operator enables one rule; a re-run of the seed must not touch it.
	if _, err := d.Exec(`UPDATE intercept_rules SET enabled = true WHERE name = $1`, hardeningRules[0].Name); err != nil {
		t.Fatal(err)
	}
	resetHardeningSeed(t, d, false)
	if err := d.seedHardeningRules(true); err != nil {
		t.Fatal(err)
	}
	if got := hardeningState(t, d); !got[hardeningRules[0].Name] || got[hardeningRules[1].Name] {
		t.Errorf("existing rows were changed by the seed: %v", got)
	}
	if v, _, _ := d.GetSetting(settingHardeningSeed); v != "done" {
		t.Errorf("settings flag = %q, want done", v)
	}

	// Flag set: no-op even when the rows are gone (operator deleted them).
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name LIKE '[hardening]%'`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedHardeningRules(true); err != nil {
		t.Fatal(err)
	}
	if got := hardeningState(t, d); len(got) != 0 {
		t.Errorf("deleted rules came back: %v", got)
	}
}
