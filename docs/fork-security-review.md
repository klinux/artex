# Fork security review (baseline 2026-11-28)

This fork starts from upstream `github.com/BaaRai/ARTEX` at commit
`3fee5917e2d887c85c911c8fb8444eb296441481`. Norma (`github.com/BaaRai/Norma` v0.4.12,
commit `6f8b270a424f028cd4657b6a91dd92277b13163b`) is vendored in `third_party/norma`.
Its canonical fork is `github.com/klinux/artex-norma`.

## Result

The review found no backdoor, hidden auth bypass, covert exfiltration, telemetry, or
hidden or obfuscated model instructions in ARTEX or Norma at these commits.

Scope:
- the targeted review of build and supply chain, auth, outbound network, executor
  isolation, the scope gate and approvals, the network-facing API, prompts and skills,
  and Norma;
- a search for invisible or bidi characters and encoded blobs;
- a search of the git history for leaked secrets (only test fixtures were found);
- a check that the vendored Norma tree is identical to the audited tag.

It was not a line-by-line read of the whole codebase. Large upstream dependencies
(aws-sdk-go-v2, pgx, go-mitmproxy, modernc sqlite) were not audited.

## Changes made when the fork was created

- `.github/workflows/bot.yml` and `release.yml` were moved to
  `.github/workflows-disabled/`. See the README there.
- Norma is vendored in `third_party/norma`, and `go.mod` uses
  `replace => ./third_party/norma`. Builds need no access to an external or private
  module.

## Known weaknesses (backlog)

Status after the `fix/security-hardening` merge is marked in bold. Still open: the target gate's shell coverage (High), isolation between tasks, the egress-guard in-scope DNS allowance, and plain HTTP when ARTEX_BIND_ADDR is set without TLS.

All of these look accidental or are design limits. None looks intentional.

| Severity | Issue | Location |
|---|---|---|
| High | The target gate does not stop shell commands from reaching hosts outside scope. A bare hostname (`curl evil.com`) and names built at run time are not treated as targets. The only network limit is egress-guard, which ships in `monitor` mode. The gate itself is off by default. **PARTIAL: the gate is on by default for new tasks (tasks created earlier keep their value); bare hostnames in shell commands are still not treated as targets.** | `intercept/target_extract.go:57-66`, `db/schema.sql` |
| Medium | Human approval is opt-in, and the default is allow. The default judge prompt allows calls it cannot classify. The planner and main agent get only the built-in deny rules. **PARTIAL: the judge now defaults to ASK and dumps/secret reads go to ASK; the `[hardening]` approval rules are seeded enabled on new installs (seeded disabled on existing installs that never applied them).** | `guard/guard.go:150-183`, `intercept/prompt.go` |
| Medium | Deny and ask argv rules fail open when mvdan/sh cannot parse the command. The built-in deny regexes are easy to get around (`rm -r -f`). **FIXED: an unparseable command produces ask; the built-in rm/kill/iptables regexes handle reordered flags.** | `intercept/argv_compound.go:54-57`, `db/db.go:458` |
| Medium | The always-allow denylist is incomplete: tmux, screen, at, ed/ex, nmap `--script`, cp/mv/tee/ln and ld.so are missing. **FIXED: runners, writers and loaders added; nmap/sqlmap allow rules ignore code-running options.** | `intercept/alwaysallow_denylist.go` |
| Medium | Norma WebFetch retries without the proxy on proxy errors, unless the target gate is on. The request then leaves from the host IP and is not recorded. **FIXED: ARTEX always disables the direct retry.** | `third_party/norma/tool/webfetch.go:240-250`, `agent/webfetch.go:27-29` |
| Medium | There is no isolation between tasks. All agents share one executor uid, so they can reach other tasks' run directories, processes and the shared browser profile. Server secrets stay protected. **IN PROGRESS (design `docs/design/task-egress-isolation.md`), P1a done: the `ARTEX_TASK_ISOLATION=off\|audit\|on` flag, the persisted `exec_layout` and its transition rules, and the per-task uid allocator (`exec_identities`, no reuse within a container lifetime) exist. In `audit` each task and conversation is given a uid and the uid is recorded, but processes still run as 10001; `on` was refused until enforcement landed; since P4a an explicit `on` is accepted (P1 per-task uids, P2 proxy gating and connection registry, P3 per-uid firewall, DNS stub and direct-flow teardown). The default, `off`, changes nothing.** | `server/execpriv_unix.go`, `server/sharedbrowser_profile_unix.go` |
| Medium | The session JWT is in localStorage and in a cookie without HttpOnly. There is no revocation beyond a password-version bump. **FIXED: HttpOnly SameSite=Strict cookie, 12h lifetime, logout, ingest-scoped token for the extension.** | `web/src/lib/auth.ts:21,24` |
| Medium | The MITM proxy on :8788 has no authentication and binds all interfaces inside the container (`SslInsecure: true`). Compose limits it to 127.0.0.1. `docker run -p 8788:8788` or host networking makes it an open proxy. **FIXED: Proxy-Authorization required for non-loopback clients (ARTEX_PROXY_AUTH, ARTEX_PROXY_PASSWORD).** | `Dockerfile` CMD, `traffic/traffic.go:339` |
| Medium | The egress-guard base allowlist includes github.com, gist.githubusercontent.com and oast.*. In-scope suffixes are allowed by DNS answer. **PARTIAL: gist.githubusercontent.com and bare archive.org removed; the OAST servers moved to lists/oast-domains.txt, loaded only with EGRESS_ALLOW_OAST=1. github.com stays (nuclei/bbot), and in-scope suffixes are still allowed by DNS answer.** | `egress-guard/lists/base-domains.txt` |
| Low/Medium | Rules written against a deferred or MCP tool name do not match calls made through ExecuteExtraTool. **FIXED: rules match the inner tool of ExecuteExtraTool calls.** | `server/intercept.go:831`, `third_party/norma/tool/deferred.go:269` |
| Low | Custom Python tools do not set no_new_privs. This is mitigated by stripping setuid and by compose `no-new-privileges`. **FIXED: custom tools and the shared browser start through the drop shim.** | `server/customtool.go:539` |
| Low | ARTEX_BIND_ADDR exposes the API over plain HTTP. Put TLS in front. | `docker-compose.yml` |
| Low | The api-recon scripts disable TLS verification, and runtime_harvest replays auth cookies to any URL that matches `apiPattern`. **FIXED: TLS verified by default (--insecure opt-out); credentials replayed only to the target and authHosts.** | `skills/api-recon/scripts/` |
| Low | Norma runs `npm install -g @vscode/ripgrep` unpinned when `rg` is missing. This does not apply in the container. **FIXED: opt-in via NORMA_RIPGREP_INSTALL=1, pinned to 1.15.9.** | `third_party/norma/tool/ripgrep.go:64` |
| Info | Web search defaults to DuckDuckGo, so agent queries, which may name targets, leave the instance. Prompts are editable at runtime from the DB. | `server/manager.go:347`, `server/assembly.go:242` |

## Operating guidance until fixed

- Run only on a lab network or behind enforced egress control.
- Keep the target gate on (the default for new tasks) and the `[hardening]` approval rules enabled (the default on new installs; existing installs: enable them in Intercept or run `hardening/apply-intercept-rules.sh`).
- Do not rely on the LLM judge as a security boundary.
- Keep ports bound to 127.0.0.1, and use an SSH tunnel or a TLS reverse proxy.

## Pulling from upstream

Bring upstream changes in only through a reviewed PR. Never fast-forward blindly.
Upstream rewrote its history on 2026-10-23 and lands many commits a day. For Norma,
update `klinux/artex-norma` first, review the diff, then re-import the reviewed commit
into `third_party/norma` with `git read-tree --prefix=third_party/norma/ -u <commit>`,
after removing the old tree.
