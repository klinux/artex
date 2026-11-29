# hardening — operator approval for third-party code

Intercept rules that pause the agent and ask the operator before it
**acquires** third-party code — downloads from code/exploit hosts, `git clone`,
package installs, and remote content piped straight into a shell — plus a
`third-party-code-review` skill that tells the agent to hash, blocklist-check,
read and summarize the code before running it.

Code the agent writes itself is not gated — only the point where untrusted
code enters.

## Default: on for new installs

The application seeds these rules once at startup (`db/intercept_hardening_seed.go`,
settings flag `intercept_hardening_rules_v1`):

| Install | What the seed does |
|---|---|
| New install (first start) | Inserts the rules **enabled** and makes the `third-party-code-review` skill visible to the executor agents. |
| Existing install, no `[hardening]` rules | Inserts the rules **disabled**. There is no rule change log, so the seed cannot tell "never applied" from "applied and deleted"; it does not change behaviour silently. |
| Existing install with `[hardening]` rules (you ran the script) | Touches nothing. |

The seed runs once: a rule you disable or delete later is never brought back.

**Turn on** (existing install, or to restore the shipped rules; idempotent,
replaces the `[hardening]` rows with enabled copies and restarts the `artex`
service so the interceptor reloads its rule cache):

    ./hardening/apply-intercept-rules.sh

**Turn off**: disable or delete the `[hardening]` rules under Intercept → rules
in the console. Deleting them all (`DELETE FROM intercept_rules WHERE name LIKE
'[hardening]%'`) also works; the seed will not re-add them.

`intercept-rules.sql` and the Go seed carry the same rules;
`hardening/seed_sync_test.go` fails when they drift apart.

Requests show up under Intercept → pending in the console. With no decision in
30 minutes the request is denied (the agent gets the refusal and takes another
path). Change the timeout or action in the console or in `intercept-rules.sql`.

## What this is and is not

- **Priority.** The rules are priority 70-72, **below** the built-in destructive
  denies (80/90/100). `intercept.Match` returns the first rule in priority-DESC
  order, so a command that is also destructive (e.g. `pip install x && curl -X
  DELETE ...`) still hits the built-in DELETE deny first instead of being
  downgraded to an approval.
- **Tripwire, not a boundary.** The regexes match the raw `tool_input` JSON on a
  best effort. They have bypasses and false positives — listed in
  `skills/third-party-code-review/SKILL.md`. The real control is the human
  decision on what they catch; the skill is what makes the agent behave when they
  do not.
- **One enforced rule.** Reading `/app/keys/*`, `/proc/<pid>/environ`, or the DSN
  is a `deny` (not an approval). The SHA-256 blocklist and the rest are agent
  discipline.
- **Target-only mode.** Where the run uses target-only tool mode, only the
  built-in rules are consulted and these are not; the skill still binds the agent.

## Tests

`hardening/rulecheck_test.go` parses the `[hardening]` rules straight from
`intercept-rules.sql`, runs them through `intercept.Match` (Go RE2), and
asserts the positive matches, closed bypasses, documented open bypasses/false
positives, and priority precedence below the built-in destructive denies:

    go test -v ./hardening
