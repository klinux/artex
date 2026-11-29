package hardening_test

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The application seeds db.HardeningRules(); the apply script runs
// intercept-rules.sql. Both must ship the same rules, field for field.
func TestSeedMatchesSQL(t *testing.T) {
	raw, err := os.ReadFile("intercept-rules.sql")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?s)\('(\[hardening\][^']*)',\s*true,\s*(\d+),\s*'([^']+)',\s*'([^']+)',\s*\$re\$(.*?)\$re\$,\s*'([^']+)',\s*'((?:[^']|'')*)',\s*(true|false),\s*(\d+),\s*'([^']+)'\)`)
	matches := re.FindAllStringSubmatch(string(raw), -1)
	seed := db.HardeningRules()
	if len(matches) != len(seed) || len(seed) == 0 {
		t.Fatalf("intercept-rules.sql has %d rules, the Go seed %d", len(matches), len(seed))
	}
	for i, m := range matches {
		prio, _ := strconv.Atoi(m[2])
		secs, _ := strconv.Atoi(m[9])
		got := db.HardeningRule{
			Name: m[1], Priority: prio, MatchTarget: m[3], MatchType: m[4], Pattern: m[5],
			Action: m[6], Message: strings.ReplaceAll(m[7], "''", "'"),
			TimeoutEnabled: m[8] == "true", TimeoutSeconds: secs, TimeoutAction: m[10],
		}
		if got != seed[i] {
			t.Errorf("rule %d differs:\n sql:  %+v\n seed: %+v", i, got, seed[i])
		}
	}
	if !strings.Contains(string(raw), "'"+db.HardeningSkill+"'") {
		t.Errorf("intercept-rules.sql does not make %s visible", db.HardeningSkill)
	}
}
