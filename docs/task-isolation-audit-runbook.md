# Task isolation: audit runbook (demo server)

How to run per-task egress isolation in `audit` on the demo deployment
(artex.fuseone.io, `deploy/demo/`), what to read in the logs, and when the
evidence is good enough to try `on`. Design: [task-egress-isolation.md](design/task-egress-isolation.md)
(5.11 rollout, 7 test plan).

`audit` attributes every task connection to its task and logs what `on`
would refuse, but changes no traffic: the proxies admit as today, the
firewall's verdicts are `accept` (with a log line and a counter), and DNS
stays on the container's resolvers (no stub, no redirect).

## Before the first `audit` start

1. **Back up.** The first `audit` (or `on`) start migrates the run
   directories to the per-task layout (one owner per task). `off` afterwards
   keeps that layout; going back to the shared one needs
   `artex isolation revert-layout` (below). Take a database and data backup
   first (`scripts/backup.sh`, see its header for the compose form).
2. **Image.** Deploy a build that contains P3 and P4 (run the deploy-demo
   workflow). This build accepts an explicit `on` (P4a); the default stays
   `off`, and `on` is used only once the gate passes on the deployed image
   (see "Criteria to move to `on`": the matrix, its P4d part, and the
   live-flow revocation test).
3. **Compose.** `deploy.sh` only swaps the image. Copy the current
   `deploy/demo/compose.yml` to `/opt/artex/compose.yml` by hand: it adds
   `cap_add: [NET_ADMIN]` (the server installs the firewall in the
   container's own network namespace; the host's tables are not touched) and
   passes `ARTEX_TASK_ISOLATION` from `.env`.
4. **Flag.** Add `ARTEX_TASK_ISOLATION=audit` to `/opt/artex/.env`, then
   `cd /opt/artex && docker compose up -d artex`.

   Task uids must be able to traverse the data directory and its parents
   (the others' `x` bit). The server adds it to the data directory itself
   when it is missing (`0700` becomes `0701`, logged) and refuses to start,
   naming the directory, when a parent lacks it. On the first demo audit
   start, `/opt/artex/data` was `0700` and every start failed the per-task
   self-test until it was `chmod 711` (fixed in the server since).
5. **Firewall log lines (optional).** The kernel logs packets only from the
   host's own network namespace unless `net.netfilter.nf_log_all_netns=1`.
   Without it, the firewall's audit result is visible only as counters
   (below), with no destination or uid. Turning it on is host-wide (the demo
   host is shared): every container's `log` rules start reaching the host's
   kernel log. ARTEX's rules are rate limited to 10 lines/s each. Turn it on
   for the audit window only: `sysctl -w net.netfilter.nf_log_all_netns=1`,
   and back to `0` afterwards. It is not required: counters plus the
   controlled reproduction below are enough.

## Start-up checks

`docker compose logs artex | grep '\[isolation'` right after the start:

- `[isolation] proxy connections are attributed to tasks by socket owner and
  gated per task mode=audit`: attribution is on.
- `[isolation/firewall]`: the table is installed (`nft list table inet
  artex_egress` inside the container lists it).
- `[isolation/dns] audit: DNS stays on the resolvers ...`: expected in audit.
- **Blocks `on`:** `[isolation/firewall] audit: the direct-flow teardown does
  not work here (...)`. `on` would refuse every agent process on this
  host (the kernel lacks `SOCK_DESTROY` or conntrack netlink, or a module is
  missing). Fix the host before planning `on`.
- **Blocks `on`:** any `ALERT` line.

## During the window

Run real tasks that cover the tool families of the design's real-tools
matrix (section 7): HTTP clients (curl, python, node), the ProjectDiscovery
tools, ffuf, dalfox, sqlmap, bbot, nmap `-sT`/`-sU`, ssh-family tools, the
shared browser, and DNS tools. Use approved (pinned) targets and, on
purpose, one unapproved target per family.

What to read:

| Where | Command | Meaning |
|---|---|---|
| Proxy audit | `docker compose logs artex \| grep '\[isolation/audit\] task connection'` | One line per (uid, listener, destination), with `would=allow\|block\|unknown`, the gate `code`, `cover` and `reason`. |
| Attribution gaps | `grep '\[isolation/audit\] unattributed connection'` | A proxy connection the server could not tie to a task. `owner=server` is the server itself (expected). Anything else is a gap. |
| Lost audit lines | `grep 'connection audit lines not logged'` | The audit queue overflowed or was rate limited: the window is under-sampled. |
| Direct traffic | `docker compose exec artex nft list table inet artex_egress` | The `counter` on the last rule of each `t<uid>` chain and of `policed` counts packets that `on` would reject. |
| Direct traffic, per packet | `journalctl -k \| grep 'artex-egress '` (needs `nf_log_all_netns=1`) | Prefix `artex-egress t<uid>` (a task's direct packet not in its pins), `policed` (a policed uid without a chain), `deny` (the deny set: the container's subnet, the database). |
| Health | `grep -E 'ALERT\|watchdog\|fail(ed)? closed'` | Must stay empty. |

## Classifying every `would=block` and every audit counter hit

Each one falls in one of four classes. Only the first is fine as is.

1. **Expected refusal.** An unapproved target, a derived exemption that task
   traffic does not get (D7: LLM gateways, search), DoH/DoT to a public
   resolver, a name-only pin reached directly (D3: nmap to a CDN name), an
   OAST callback that is not allowed. `on` refuses it, by design.
2. **Configuration gap.** The operator meant to allow it: a missing pin (the
   target was in scope but never approved), a passive-recon API that needs a
   recon-source entry (D6: exact host and port, proxy only), a port pin that
   should have been an any-port pin. Fix the configuration and recheck. This
   is the "false positive" of the audit: legitimate traffic the current
   configuration would refuse.
3. **Attribution gap.** `unattributed connection` with an owner other than
   the server, or `would=unknown` (the scope is not live). Blocks `on`:
   report it with the log line.
4. **Routing gap.** An HTTP tool whose requests show up as direct packets in
   a task chain's counter or `artex-egress t<uid>` lines instead of proxy
   audit lines: the tool ignored the proxy (`artex-toolwrap` should have
   added its flag). Blocks `on` for that tool: report the tool, its version
   and the command.

## Unexplained counter increments

Without log lines a counter says that some packet would have been
rejected, not which one. Any increment that the window's activity does not
explain has to be reproduced in a controlled way before the window can
close:

1. Pick a quiet moment (no other task running) and note the counters:
   `docker compose exec artex nft list table inet artex_egress > before.txt`.
2. Rerun the suspected command alone, as the same task (same uid), then read
   the counters again into `after.txt` and diff them. The chain whose
   counter moved names the uid (`t<uid>`) or `policed`/`deny`.
3. If the delta does not name the destination, trace that uid's packets
   for the rerun. Use a table of your own: a rule added to `artex_egress`
   is drift for the watchdog, which renders the table again within 10 s.
   Tracing needs no sysctl and works in the container's namespace:

   ```sh
   docker compose exec -T artex nft -f - <<'NFT'
   table inet artex_repro {
     chain out {
       type filter hook output priority -10;
       meta skuid <uid> meta nftrace set 1
     }
   }
   NFT
   docker compose exec artex nft monitor trace    # rerun the command meanwhile
   docker compose exec artex nft delete table inet artex_repro
   ```

   The trace shows each packet's destination and the `artex_egress` rule
   that took the verdict; the chain's final `counter accept` (audit) is the
   would-be reject.

An increment that still cannot be put in one of the four classes blocks
`on`.

## Criteria to move to `on`

All of these, over a window of at least one week of normal use or 20 tasks,
whichever is longer:

- every tool family above ran at least once against an approved and an
  unapproved target;
- every `would=block` and every counter increment is in class 1, or in
  class 2 and fixed; an increment that could not be reproduced and
  classified (above) blocks `on`;
- no class 3 or class 4 entries left;
- no `ALERT`, no watchdog drift, no lost audit lines (or a rerun without
  them);
- the start-up check for the direct-flow teardown passed;
- the proxy-flag compatibility test (`scripts/toolwrap/lab/check-tool-proxy.sh`,
  CI job `toolproxy`) is green. It only shows that each recon tool of the
  image's tools stage, called through `artex-toolwrap`, sends its requests
  to a proxy. It builds `--target tools`, not the deployed image, leaves
  bbot out, and never goes through the server or its gate;
- **mandatory: the gate.** All of it, for the image that will run `on`:
  - the real-tools matrix (`scripts/matrix/run_matrix.py`, job `matrix` of
    the deploy-demo workflow, which runs it on every pushed image and keeps
    the results as an artifact) passes in `audit` and in `on`. Every tool
    family runs as a task uid through the server against an approved and an
    unapproved lab target, and each cell asserts its declared path: through
    the proxy or direct, the proxy and firewall counters, the audit
    `would=block` lines, and no hit on a refused target. Its self-test (a
    tool past its wrapper) must be flagged. See `scripts/matrix/README.md`;
  - the matrix includes its P4d cells and they pass: SSH/sshpass as task
    uids against a lab sshd, the shared browser and Playwright MCP driven
    through the server, SOCKS5 with a real tool (TCP, and UDP ASSOCIATE),
    and IPv6 targets (approved and not, proxied and direct);
  - the live-flow revocation test passes: `TestTeardownNetns`
    (`ARTEX_NETNS_TEST=1`, server package; design "P3c status"), run
    locally as root in a network namespace, since CI cannot run it. An
    established direct flow ends on revocation, its conntrack entry is
    deleted, and other uids' flows stay.
  `on` stays unauthorized until P4d is merged, `TestTeardownNetns` is green,
  and a deploy of the combined main succeeds. The default stays `off`.

Known differences between `audit` and `on` that the window does not
exercise:

- DNS: `on` sends every port-53 packet of the tasks to the ARTEX stub, which
  forwards to the same resolvers, refuses zone transfers (AXFR/IXFR) and
  limits each task to 500 queries/s (burst 1000). A tool that relies on a
  target's own name server, or a bbot run with large DNS brute-forcing, will
  behave differently. Plan a short supervised `on` trial for those.
- The direct-flow teardown (sockets destroyed, conntrack entries deleted on
  revocation) runs only in `on`.

## Rollback

- `on` → `audit` or `off`: change `ARTEX_TASK_ISOLATION` in `.env` and
  `docker compose up -d artex`. The per-task layout stays.
- Back to the shared layout (`revert-layout`): only with the flag `off`, no
  task running and no draining or quarantined uid:

  ```sh
  cd /opt/artex
  docker compose stop artex
  docker compose run --rm --no-deps --entrypoint /app/artex \
    -e ARTEX_TASK_ISOLATION=off artex isolation revert-layout -data /app/data
  docker compose up -d artex
  ```
