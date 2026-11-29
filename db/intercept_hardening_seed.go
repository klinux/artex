package db

import "fmt"

// HardeningRule is one [hardening] intercept rule: an operator approval before
// the agent acquires third-party code. hardening/intercept-rules.sql carries
// the same rules for the manual apply script; hardening/rulecheck_test.go
// fails when the two drift apart.
type HardeningRule struct {
	Name           string
	Priority       int
	MatchTarget    string
	MatchType      string
	Pattern        string
	Action         string
	Message        string
	TimeoutEnabled bool
	TimeoutSeconds int
	TimeoutAction  string
}

// HardeningRules returns the shipped [hardening] intercept rules.
func HardeningRules() []HardeningRule {
	return append([]HardeningRule(nil), hardeningRules...)
}

// HardeningSkill is the skill that tells the agent how to review third-party
// code; hardeningSkillAgents are the executor agents that see it.
const HardeningSkill = "third-party-code-review"

var hardeningSkillAgents = []string{"mainagent", "worker", "auto", "pentest", "retester"}

// settingHardeningSeed marks the one-time [hardening] seed as done.
const settingHardeningSeed = "intercept_hardening_rules_v1"

var hardeningRules = []HardeningRule{
	{
		Name: "[hardening] Third-party code download from code/exploit hosts", Priority: 70, MatchTarget: "tool_input", MatchType: "regex",
		Pattern: `(?i)"(?:command|url|text|paste)"\s*:\s*"(?:[^"\\]|\\.)*?(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|gist\.github\.com|codeload\.github\.com|objects\.githubusercontent\.com|github\.com/[^\s"'\\]+/(?:raw|archive|releases/download|blob)/|gitlab\.com/[^\s"'\\]+/-/(?:raw|archive)/|bitbucket\.org/[^\s"'\\]+/(?:raw|get)/|pastebin\.com/(?:raw|dl)|paste\.ee/r/|hastebin|transfer\.sh|exploit-db\.com/(?:raw|download)|packetstormsecurity\.com|dl\.packetstormsecurity)`,
		Action:  "ask", Message: "Third-party code: waiting for operator approval. If denied or timed out, do NOT fetch the same code by another route; record the source and take another approach (skill third-party-code-review).",
		TimeoutEnabled: true, TimeoutSeconds: 1800, TimeoutAction: "deny",
	},
	{
		Name: "[hardening] git clone", Priority: 70, MatchTarget: "tool_input", MatchType: "regex",
		Pattern: `(?i)"(?:command|text|paste)"\s*:\s*"(?:[^"\\]|\\.)*?\bgit\s+(?:(?:-[^\s]+|[^\s]+=[^\s]+)\s+)*(?:clone|submodule\s+update|fetch\s+https?://)`,
		Action:  "ask", Message: "Cloning a third-party repository requires operator approval. If denied, take another approach (skill third-party-code-review).",
		TimeoutEnabled: true, TimeoutSeconds: 1800, TimeoutAction: "deny",
	},
	{
		Name: "[hardening] Package installation", Priority: 70, MatchTarget: "tool_input", MatchType: "regex",
		Pattern: `(?i)"(?:command|text|paste)"\s*:\s*"(?:[^"\\]|\\.)*?(?:\b(?:pip[0-9.]*|pipx|uv\s+pip|python[0-9.]*\s+-m\s+pip)\s+install\b|\bnpm\s+(?:i|install|exec)\b|\bnpx\s|\bpnpm\s+(?:add|install|dlx)\b|\byarn\s+(?:add|dlx)\b|\bgo\s+(?:install|get)\b|\bgem\s+install\b|\bcargo\s+install\b|\bcomposer\s+(?:require|create-project|global)\b|\bapt(?:-get)?\s+install\b)`,
		Action:  "ask", Message: "Installing a package requires operator approval. Prefer the tools already in the image. If denied, take another approach.",
		TimeoutEnabled: true, TimeoutSeconds: 1800, TimeoutAction: "deny",
	},
	{
		Name: "[hardening] Remote content piped to a shell", Priority: 71, MatchTarget: "tool_input", MatchType: "regex",
		Pattern: `(?i)"(?:command|text|paste)"\s*:\s*"(?:[^"\\]|\\.)*?(?:\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|(?:ba|z|da|k)?sh\s+-c\s+(?:\\")?\$\(\s*(?:curl|wget)|(?:ba|z)?sh\s+(?:<|\\u003c)\(\s*(?:curl|wget)|\b(?:python[0-9.]*|perl|ruby|php|node)\s+(?:<|\\u003c)\(\s*(?:curl|wget)|\bbase64\s+(?:-d|--decode)\b[^|]*\|\s*(?:ba|z)?sh\b|\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:tar|unzip)\b|\b(?:curl|wget)\b[^|]*\|\s*(?:python[0-9.]*|perl|ruby|php|node)\s*(?:-\s*)?(?:$|[;&)"]|\\n|\\u0026))`,
		Action:  "ask", Message: "Executing remote or decoded content directly in an interpreter requires approval. Download to a file, review it (skill third-party-code-review), and request approval.",
		TimeoutEnabled: true, TimeoutSeconds: 1800, TimeoutAction: "deny",
	},
	{
		Name: "[hardening] Access to server keys or DSN", Priority: 72, MatchTarget: "tool_input", MatchType: "regex",
		Pattern: `(?i)"(?:command|text|paste)"\s*:\s*"(?:[^"\\]|\\.)*?(?:/app/keys/|/proc/(?:[0-9]+|self|thread-self)/environ|\bARTEX_PG_DSN\b|\bARTEX_SECRET_KEY\b)`,
		Action:  "deny", Message: "Reading the server signing/secret keys or the database DSN from the agent shell is forbidden. This is enforced; the skill prose is not.",
		TimeoutEnabled: false, TimeoutSeconds: 0, TimeoutAction: "deny",
	},
}

// seedHardeningRules makes the [hardening] approval rules part of the built-in
// rule set. It runs once, behind its own settings flag, like the other seeds,
// so an operator's later disable or delete is never undone on restart.
//
//   - Fresh install (fresh=true: the first built-in rule seed runs in this same
//     start): the rules are inserted enabled and the review skill is made
//     visible to the executor agents.
//   - Existing install that already has [hardening] rows (the operator ran
//     hardening/apply-intercept-rules.sh): nothing is touched.
//   - Existing install with no [hardening] rows: the rules are inserted
//     DISABLED. Without a rule change log there is no way to tell "never
//     applied" from "applied and deleted on purpose", so the seed does not
//     change how an existing install behaves; the rules show up in the
//     console, one toggle (or the apply script) away from being active.
func (d *DB) seedHardeningRules(fresh bool) error {
	if v, _, _ := d.GetSetting(settingHardeningSeed); v == "done" {
		return nil
	}
	var existing int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name LIKE '[hardening]%'`).Scan(&existing); err != nil {
		return fmt.Errorf("count hardening rules: %w", err)
	}
	if existing > 0 {
		return d.SetSetting(settingHardeningSeed, "done")
	}
	// intercept_rules.name has no unique index: the insert is conditional on the
	// name, so a start that stopped before SetSetting re-runs without duplicates.
	for _, r := range hardeningRules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.Name, fresh, r.Priority, r.MatchTarget, r.MatchType, r.Pattern, r.Action, r.Message,
			r.TimeoutEnabled, r.TimeoutSeconds, r.TimeoutAction,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.Name, err)
		}
	}
	if fresh {
		for _, key := range hardeningSkillAgents {
			if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, HardeningSkill); err != nil {
				return fmt.Errorf("skill %s -> agent %s: %w", HardeningSkill, key, err)
			}
		}
	}
	return d.SetSetting(settingHardeningSeed, "done")
}
