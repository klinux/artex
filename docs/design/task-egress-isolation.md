# Design: per-task executor isolation and kernel-enforced egress

Status: proposal, with a tested prototype (`egressfw/`). Not wired into the server.
Branch: `design/task-egress-isolation`. Audience: the engineers who implement it.

## 1. Problem

Two findings from `docs/fork-security-review.md` remain open:

1. **High: the target gate stops only targets a command declares.**
   `intercept/target_extract.go:202-300` reads URLs with a scheme, IP literals, CIDRs
   and `host:port` from the command string. `curl evil.com`, a host taken from a file,
   or a name built at run time is not a target, and nothing in the kernel stops the
   connection. egress-guard (`egress-guard/`) is optional, ships in `monitor` mode,
   and allows whole suffixes by DNS answer.
2. **Medium: tasks are not isolated from each other.** Every agent process of every
   task runs as one uid/gid (10001, `server/execpriv.go:25-28`). The run directories
   are `root:10001 2775` (`server/execpriv_unix.go:356-358`), the spill directory is
   group-readable (`:385`), the executor home is shared (`:72-96`), and the server
   umask is `002` (`:331`). A prompt-injected worker in task A can read and change
   task B's evidence, signal or `ptrace` B's processes, read `/proc/<pid>/environ`,
   and reach B's shared-browser session.

The review also hides a third problem, found while checking the proposed design:

3. **The recording proxy applies no target gate at all.** Bash commands get
   `HTTP(S)_PROXY`/`ALL_PROXY` (`agent/worker.go:247-270`), but the MITM proxy only
   authenticates (`traffic/proxyauth.go:128-142`, loopback clients need no
   credentials), paces (`traffic/pace.go:26-42`) and records. go-mitmproxy dials
   upstream itself with a plain `net.Dialer` (`go-mitmproxy@v1.9.2/proxy/proxy.go:122-134`);
   ARTEX has no dial hook. The SOCKS5 and transparent listeners call
   `Interceptor.DialSOCKS5` (`server/manager.go:517-529`), but their dial context
   carries no `TargetScope`, so only the global asset block rules apply
   (`intercept/target_dial.go:217-257`), never the task's pins. Today the gate on
   proxied Bash traffic is the command-string check, nothing else.

So "allow the agents only the ARTEX proxy" is not enough by itself: the proxy has
to learn which task a connection belongs to and enforce that task's gate.

## 2. Goals and non-goals

Goals

- G1. An agent process can open a network connection only to (a) ARTEX's own
  loopback listeners, (b) DNS, and (c) the addresses its own task's scope and pins
  allow. The kernel enforces this, whatever the command line looks like.
- G2. The proxies apply the gate of the task that owns the connection, so a host
  named at run time triggers the normal approval flow.
- G3. Each task's processes and files are separated by the kernel: files, signals,
  `ptrace`, `/proc/<pid>/{environ,fd,mem}`, loopback listeners, browser profile.
- G4. Fail closed: a missing rule, an unknown uid, a failed update or a dead
  helper means no connection, never an open one.
- G5. Behind a flag (`ARTEX_TASK_ISOLATION=off|audit|on`), default `off` at first.

Non-goals

- Stopping DNS exfiltration (queries to an attacker's authoritative server through
  the recursive resolver). It is logged and rate limited, not prevented (section 6.5).
- Hiding command lines across tasks: `/proc/<pid>/cmdline` stays world-readable
  without `hidepid`, which needs `CAP_SYS_ADMIN` to remount `/proc` (section 6.9).
- Protecting against a compromised server (root) process.
- Replacing egress-guard: it filters the whole container at the host, including the
  server's own traffic, and stays a useful outer layer.

## 3. Current architecture (relevant parts)

```
                    root: artex server (Go)                       container netns
  +-------------------------------------------------------------+
  | agents (Norma) --exec bash--> PATH shim (artex as "bash")    |
  |   execpriv_unix.go:625 InstallBashShim  -> runBashShim:682   |
  |   enterExecutor:705 (no_new_privs, env allowlist, dropTo:761)|
  | custom tools  customtool.go:564 -> execDropCommand           |
  | stdio MCP     mcpdiscover.go:24, assembly.go:109 -> drop shim|
  | shared Chromium sharedbrowser.go:467 -> drop shim            |
  | file tools    agent/filetools_identity.go:17 (setfsuid)      |
  |                                                              |
  | recording proxy (MITM) :8080  no gate, records, paces        |
  | SOCKS5 :1080 / transparent :1081 (opt-in) global rules only  |
  | CDP proxy 127.0.0.1:<random> token per run                   |
  +-------------------------------------------------------------+
        all agent processes: uid 10001 gid 10001, no_new_privs
```

Identity. `ResolveExecPrivilege` (`server/execpriv.go:51-67`) produces one
`ExecPrivilege{UID,GID}` for the process. `InstallBashShim` stores it in the
*process* environment (`ARTEX_EXEC_UID/GID`, `execpriv_unix.go:654-659`), and the
shim reads it back (`execIDsFromEnv`, `:749`). `execDropCommand` puts it into argv
(`execpriv.go:122-132`). The file tools use a process-global identity
(`agent.SetFileToolIdentity`, `execpriv_unix.go:285-289`;
`agent/filetools_identity.go:17-29`). The run-dir and spill makers are global
callbacks bound to the one gid (`execpriv_unix.go:276-281`).

Layout (`PrepareExecPrivilege`, `execpriv_unix.go:255-335`):

| Path | Owner / mode today |
|---|---|
| `<data>/tasks`, `<data>/sessions`, `<data>/tasks/<id>` | `root:root 0755` |
| `<data>/tasks/<id>/{main,i<N>}`, `<data>/sessions/<id>` | `root:10001 2775` |
| `<data>/spill` | `root:10001 0750`, files `0640` |
| `<data>/exec-home` | `10001:10001 0700` (shared by all tasks) |
| `<data>/exec-scripts` | `root:10001 0750`, scripts `0640` |
| `<data>/browser-profiles/<scope>` | per task/session, executor-owned (`sharedbrowser_profile_unix.go:38`) |
| `$TMPDIR/norma` | `root:root 0755`; output files written by the server with umask 002 |

Env allowlist: `server/execenv_unix.go:28-39`. Isolation self-test: `IsolationSelfTest`
(`server/isolation_unix.go:64`) probes from a real executor process.

Traffic. `proxyEnv` sets the proxy variables and CA trust (`agent/worker.go:247-270`);
with capture on the URL carries the pace marker user `artex-pace`
(`egress/pace.go:20-42`, only the password is checked). `Manager.ProxyAddr`
(`server/manager.go:916-924`) returns the recording proxy when capture is on, the
*global proxy* when it is off, or `""` (direct, no proxy at all). The gate's own
dialer (`intercept/target_dial.go:41-115`) protects only in-process clients
(WebFetch, http custom tools, enrich) and treats every pin as name-only behind a
proxy (`intercept/target_gate.go:211-217`).

Scope. A pin (`db/target_pins.go:59-79`) is `(scope, host, port, pinned_ips[],
name_only_effective)`; port 0 covers every port (`ActiveTargetPins`, `:118-130`);
hosts may be names, IPs or CIDRs. Exemptions: operator-stored (seeded with
pypi/npm/Debian, `:534-546`) and *derived* (LLM gateways, search backend, platform
proxies; `intercept/target_exempt.go:61-74`), never resolved or voided.

Shared resources. The shared browser is one Chromium that serves one profile scope
at a time and relaunches on a scope change (`sharedbrowser.go:355-372`); it gets the
proxy through `--proxy-server` without credentials (`:330-332`). The CDP proxy
listens on `127.0.0.1:0` with a per-run token visible in `/proc/<pid>/cmdline`
(`sharedbrowser_cdp_proxy.go:19-45`). stdio MCP servers are spawned per agent run
(`server/assembly.go:82-122`); MCP discovery runs outside any task
(`mcpdiscover.go:56-60`).

Container. `no-new-privileges:true` (`docker-compose.yml:37-38`), Docker default
capabilities (no `NET_ADMIN`). Tools: Debian `nmap hydra ncrack ...`
(`Dockerfile:174-180`), ProjectDiscovery binaries, ffuf, dalfox, sqlmap, bbot,
Chromium/Playwright; nuclei templates are baked (`Dockerfile:217-225`).

## 4. Validation of the proposed direction

| Proposal | Verdict | Evidence / change |
|---|---|---|
| One executor uid per task | **Confirmed.** The kernel then separates files, signals, ptrace and `/proc/<pid>/environ`. | Needs per-call identity in 6 places (section 5.2). |
| nft table in the container netns, `meta skuid` | **Confirmed**, tested in an unprivileged user+net namespace (`egressfw/netns_linux_test.go`). | Socket owner = fsuid at `socket()`; packets without a full socket (kernel RST/ICMP, SYN-ACK) do not match the skuid rule and pass, which is what we want. |
| (a) loopback proxies "which enforce the gate per connection" | **Not true today** (problem 3). | Add kernel attribution (`SocketOwner`, section 5.5) and a per-task gate in the proxies. Proxy-Authorization is not a safe task id: it is not checked for loopback, Chromium cannot send it, and a token in the environment leaks to evidence files. |
| (b) DNS | **Changed.** Allowing port 53 anywhere is a free UDP channel to any host. PD tools and bbot use their own resolver lists. | Redirect every port-53 packet of a task uid to an ARTEX DNS stub (NAT at `dstnat-1`), section 5.4. |
| (c) direct to scope/pinned IPs | **Confirmed**, with sets keyed by address (any port) and by address+proto+port, because pins are per port. CIDR pins become intervals. | Name-only pins cannot be expressed by address: proxy only (decision D3). |
| Sets updated on approval | **Confirmed**, per-task sets + per-task chain + uid→verdict map, so a task's update is one atomic transaction that touches no other task. | `RenderTaskUpdate`, `RenderTaskRemove`. |
| Capture off | **Gap.** With capture off agents get the *global* proxy (remote) or nothing (`manager.go:916-924`); under the nft policy both would be blocked or ungated. | With isolation on, agents always get a local ARTEX proxy (decision D8). |

Additional findings that shape the design:

- uid range must fit in 0-65535: under rootless Docker, Podman or `userns-remap`
  the container maps only 65 536 ids and `setuid(200000)` fails with `EINVAL`.
- `AF_PACKET` sockets bypass netfilter. They need `CAP_NET_RAW`, which a dropped
  executor never has (setuid clears all capabilities; `no_new_privs` blocks file
  caps). The self-test must assert it.
- Local `REJECT` surfaces to tools as `EHOSTUNREACH` (IPv4 TCP), `EACCES` (IPv6
  TCP) or `EPERM` (UDP `sendto`): fast failure, no timeouts (observed in the test).
- `goto` from a vmap returns to the *caller of the jumping chain*, which would fall
  through to the base chain's `policy accept`. The prototype uses `jump`, ends every
  task chain and `policed` with its own reject, and repeats the reject in the base
  chain. A unit test checks each chain ends in a verdict.
- The CDP token is readable cross-task from `/proc/<pid>/cmdline` even with
  per-task uids; the CDP proxy must also check the client's socket owner.
- `/tmp/norma` output files and `/tmp` files of agents are world-readable under
  umask 002; per-task `TMPDIR` and umask `007` are needed.

## 5. Proposed design

```
 task A procs (uid 20001)        task B procs (uid 20002)          server (uid 0, not policed)
        |  connect()                    |                                 |
        v                               v                                 |
  [nat output prio -101] port 53 --> dnat 127.0.0.1:5353 (DNS stub)       |
  [filter output prio 0] meta skuid {10001, 20000-29999} jump policed     |
     policed: local listeners (proxy, socks, CDP, stub) ...... accept     |
              deny set (loopback, link-local, own addrs, DB) . reject     |
              meta skuid vmap @dispatch --> t20001 / t20002               |
                  tN: @tN_any4/6 (addr, any port) ........... accept      |
                      @tN_port4/6 (addr . proto . port) ...... accept     |
                      reject                                              |
              (no chain for the uid) ......................... reject     |
        |
        v  127.0.0.1:8080 (MITM) / :1080 (SOCKS5) / :1081 (transparent)
   accept -> SocketOwner(peer) = 20001 -> scope(task A) -> gate(host:port) -> pinned dial
```

### 5.1 uid allocation and lifecycle

- Range `ARTEX_TASK_UID_RANGE`, default **20000-29999** (fits the 16-bit userns map;
  decision D1). gid = uid. 10001 stays as the *untasked* executor (MCP discovery,
  isolation self-test, chat without a conversation), policed with no chain: proxy and
  DNS only.
- Scope = task or conversation (`db.TargetScopeRef` already has both). Each gets its
  own uid lazily, at the first agent process.
- Table `exec_identities(uid PK, task_id NULL, conversation_id NULL, state
  active|draining|free, allocated_at, released_at)`, unique on the scope. The
  allocation survives restarts because files on disk carry the uid.
- Release (task deleted/archived, conversation deleted): (1) `RenderTaskRemove`
  (network closed first); (2) reap: a shim mode `__artex-exec-reap <uid>` drops to the
  uid and calls `kill(-1, SIGKILL)` until `ESRCH` (kill -1 reaches exactly the
  processes of that uid, forks included); (3) files: run dirs removed or chowned to
  `root:root` on archive; (4) state `free` after a quarantine sweep finds no file
  of the uid under `<data>` and `/tmp`. Pick the least recently freed uid.
- Archive restore (`task_archive_package.go:246`) chowns to the restored task's new uid.
- Exhausted range: new runs fail with a clear error; nothing falls back to 10001.

### 5.2 Applying the identity per scope

`ExecPrivilege` stays the *policy* (enabled, range); the *identity* comes from the
context of each run (`intercept.TargetScope` is already there, `server/engine.go:932`,
`:1255`). Changes:

| Site | Today | Change |
|---|---|---|
| Bash/shell/background (Norma) | process env `ARTEX_EXEC_UID/GID` (`execpriv_unix.go:654-659`) | Put `ARTEX_EXEC_UID/GID/HOME/TMPDIR` in each agent's `BashEnv` (Norma passes it, `third_party/norma/harness/tools.go:93`). With isolation on, do **not** set them process-wide: a bash started without them fails in the shim (`execIDsFromEnv`). A nested bash with forged values fails in `dropTo` (not root). Verify the interactive shell and background tasks use `BashEnv`. |
| Custom tools | `customToolCommand(ctx, s.execPriv, ...)` (`customtool.go:498,564`) | identity from ctx |
| stdio MCP per run | `connectMCP(ctx, dial, priv)` (`assembly.go:109`) | identity from the run info already in ctx |
| MCP discovery | `s.execPriv` (`mcpdiscover.go:57`) | untasked uid 10001 |
| Shared browser | launched as 10001 (`sharedbrowser.go:467`) | launch as the scope's uid; it already relaunches on a scope change (`:360`) |
| File tools | global `SetFileToolIdentity` (`execpriv_unix.go:285`) | identity from ctx; no identity in ctx = refuse (fail closed) |
| Run/spill dir makers | global gid (`:276-281`) | take the scope's gid |
| Shims | `enterExecutor` (`:705`) | also set umask `007`; drop `CAP_NET_ADMIN`/`CAP_NET_RAW` from the bounding set before `setuid` (defence in depth) |

### 5.3 Filesystem layout

| Path | New owner / mode |
|---|---|
| `<data>/tasks`, `<data>/sessions` | `root:root 0711` (traverse, no listing of other ids) |
| `<data>/tasks/<id>` | `root:T 0750` |
| `<data>/tasks/<id>/{main,i<N>}` | `root:T 2770` |
| `<data>/sessions/<id>` | `root:C 2770` |
| `<data>/spill/<scope>/` | `root:T 0750`, files `root:T 0640` |
| `<data>/exec-home/<uid>` | `T:T 0700` (per task; caches are per task) |
| `<data>/exec-tmp/<uid>` | `T:T 0700`, exported as `TMPDIR` |
| `<data>/exec-scripts/<uid>` | `root:T 0750`, scripts `0640` |
| `<data>/browser-profiles/<scope>` | `T:T 0700` |
| Norma output (`$TMPDIR/norma/<session>`) | `root:T 0750`, files `0640` |

The server (root) keeps reading everything through `CAP_DAC_OVERRIDE` (Docker
default). Server umask becomes `007`. Migration with the flag on: one pass that
allocates uids for open tasks and re-owns their directories with the same
`O_NOFOLLOW`/`fchown` discipline as `shareOpenedExecEntry` (`execpriv_unix.go:567`);
closed tasks become `root:root 0750` and get a uid only when they run again.

### 5.4 nft ruleset (prototype: `egressfw/`)

API: `Render(cfg, tasks)` (whole table, one atomic transaction: create, delete,
recreate), `RenderTaskUpdate(cfg, task)` (flush and refill one task's four sets and
chain, set its dispatch entry), `RenderTaskRemove(cfg, uid)` (idempotent: each object
is added before it is deleted), `RenderLocal(cfg)` (local listener sets, for the
CDP proxy's run-time port), `Apply(ctx, script, check)` (`nft [-c] -f -`).
`Validate` refuses an allow entry that overlaps the deny set (so `0.0.0.0/0`, a
loopback or metadata pin, or the container's own subnet cannot be allowed), a task
uid outside the policed ranges, root in a range, non-loopback local listeners.
Allow lists are normalised (nested prefixes removed, a port entry under a
whole-host entry removed, ProtoAny+port → TCP and UDP) and sorted.

Example (`Render` output, redirect DNS mode, abridged):

```
table inet artex_egress {}
delete table inet artex_egress
table inet artex_egress {
	set local_tcp4 { type ipv4_addr . inet_service
		elements = { 127.0.0.1 . 1080, 127.0.0.1 . 5353, 127.0.0.1 . 8080, 127.0.0.1 . 41873 } }
	set local_udp4 { type ipv4_addr . inet_service; elements = { 127.0.0.1 . 5353 } }
	set deny4 { type ipv4_addr; flags interval
		elements = { 0.0.0.0/8, 100.100.100.200, 127.0.0.0/8, 168.63.129.16,
		             169.254.0.0/16, 172.31.250.0/24, 224.0.0.0/4, 240.0.0.0/4 } }
	set deny6 { ... ::1, ::ffff:0.0.0.0/96, fd00:ec2::254, fe80::/10, ff00::/8 }
	map dispatch { type uid : verdict
		elements = { 20001 : jump t20001, 20002 : jump t20002 } }
	set t20001_any4  { type ipv4_addr; flags interval; elements = { 198.51.100.0/28, 203.0.113.10 } }
	set t20001_any6  { type ipv6_addr; flags interval; elements = { 2001:db8::10 } }
	set t20001_port4 { type ipv4_addr . inet_proto . inet_service; flags interval
		elements = { 192.0.2.80 . tcp . 443 } }
	chain t20001 {
		ip daddr @t20001_any4 accept
		ip6 daddr @t20001_any6 accept
		meta l4proto { tcp, udp } ip daddr . meta l4proto . th dport @t20001_port4 accept
		meta l4proto { tcp, udp } ip6 daddr . meta l4proto . th dport @t20001_port6 accept
		limit rate 10/second log prefix "artex-egress t20001 " level info
		counter reject with icmpx admin-prohibited
	}
	chain policed {
		meta l4proto tcp ip daddr . tcp dport @local_tcp4 accept
		meta l4proto udp ip daddr . udp dport @local_udp4 accept      (+ v6)
		ip daddr @deny4 counter reject with icmpx admin-prohibited    (+ v6)
		meta skuid vmap @dispatch
		counter reject with icmpx admin-prohibited
	}
	chain output {
		type filter hook output priority filter; policy accept;
		meta skuid { 10001, 20000-29999 } jump policed
		meta skuid { 10001, 20000-29999 } counter reject with icmpx admin-prohibited
	}
	chain dns_redirect {
		type nat hook output priority -101; policy accept;
		meta nfproto ipv4 meta skuid { 10001, 20000-29999 } meta l4proto { tcp, udp } th dport 53 dnat ip to 127.0.0.1:5353
	}
}
```

Notes:
- The filter runs at priority 0, after output DNAT, so it judges the translated
  destination; the DNS NAT runs at -101 to win over Docker's own 127.0.0.11 NAT.
  In resolver mode, DNS is matched on `ct original` (pre-NAT) address and port.
- No `ct state established accept`: every packet is judged against the current
  sets, so a revoked pin closes established connections too.
- The whole policed range is closed by default: an allocated uid without a chain
  reaches only the local listeners and DNS.
- The Deny config takes the container's own addresses (all interfaces), the
  database host and the Docker subnet, computed at start-up.
- IPv6: same sets. If the container has no IPv6, the sets are empty and v6 is
  closed. A v6 DNS stub is optional; without it v6 port-53 packets are rejected.
- Requirements: kernel ≥ 5.6 (concatenated interval sets), nft ≥ 0.9.4.
  Production can switch to `github.com/google/nftables` (netlink, no binary); the
  text renderer stays useful for logs, `nft -c` checks and the watchdog.

### 5.5 Feeding the sets

Source of truth is the database; the feeder is a server component subscribed to:
pin approved/superseded (`db.ResolveTargetRequest`, `intercept/intercept.go:1039`),
pin revoked (`server/intercept.go:570-614`), task/conversation deleted
(`revokeTaskPins`, `db/target_pins.go:164`), scope (company scope CIDRs) changed,
uid allocated/released.

- Pin with `pinned_ips` and port 0 → `any` elements; port p → `port` elements
  (TCP+UDP). CIDR pin → interval. These are the addresses resolved when the request
  was raised, the ones a human approved (`target_gate.go:244-256`).
- Name-only pins (`name_only_effective`) → no element: proxy only (D3).
- Changing IPs (CDN): no silent re-resolution into the firewall. When the gate's
  own dial (proxy or in-process) sees an address outside the pin it already raises
  a request (`coveringPin` subset check, `target_gate.go:404-410`); the approval
  updates the pin, then the set. A periodic re-resolve (e.g. 15 min) of active
  name pins can raise such requests proactively.
- Exemptions: stored exemptions (package registries, all on CDNs) → proxy only,
  never in the sets; derived exemptions (LLM gateways, search) are for the server
  (uid 0, not policed) and should **not** be honoured for task-attributed proxy
  connections (D7).
- Each change renders one `RenderTaskUpdate` for the affected uid from the full
  current pin list (not a delta), so a lost event heals at the next change; a full
  `Render` runs at start-up and every N minutes as reconciliation.

### 5.6 DNS

Default mode **redirect**: an ARTEX DNS stub (`github.com/miekg/dns` is already a
dependency) on `127.0.0.1:5353` UDP+TCP, started before the table. It forwards to
the resolvers of `/etc/resolv.conf` (Docker's 127.0.0.11 or the host's), logs
`(uid if known, qname, answers)`, and rate-limits per source port/uid. Tools that
bring their own resolver list (nuclei/httpx/subfinder's fastdialer, bbot, dnsx) are
transparently served by the stub. UDP attribution: connected UDP sockets resolve
through `/proc/net/udp` or sock_diag; unconnected ones may not (logging only).
Later (optional): allow-by-answer for operator-flagged names (D3).

### 5.7 Proxy task attribution and gating

- On accept, each listener calls `SocketOwner(peer, local)` (prototype:
  `/proc/net/tcp{,6}`; production: `NETLINK_SOCK_DIAG` exact-tuple query). The uid
  maps to a scope via the allocation registry. The kernel answer cannot be forged
  by the client. uid 0 → server's own in-process clients (already gated in-process,
  keep as today); policed uid without scope or unknown uid → refuse (407/403).
- MITM: record `ClientConn.Id → scope` in an addon `ClientConnected` hook; gate
  each CONNECT and each plain-HTTP request in `Requestheaders` with the scope
  (request-level decision; go-mitmproxy may pool upstream connections for plain
  HTTP, so a dial-only check is not enough); answer 403 with the platform code
  (`TARGET_APPROVAL_PENDING` opens the request like `dialTarget` with wait 0,
  `target_dial.go:99-107`). Add a dial hook to go-mitmproxy (D5) so the upstream
  connection goes to the pinned addresses, which also ends the "every pin is
  name-only behind the proxy" weakening for the recording proxy.
- SOCKS5 / transparent: wrap accept, put `intercept.WithTargetScope(ctx, scope)`
  into the dial context; `DialSOCKS5` then takes the existing task path
  (`target_dial.go:221-223`).
- CDP proxy: accept a client only if its socket owner is the uid of the run that
  owns the token.
- The pace marker keeps working unchanged (user name of Proxy-Authorization).

### 5.8 Shared browser and MCP

- Shared browser: one Chromium at a time, launched as the scope's uid with that
  scope's profile; a scope switch already relaunches it, now also changing uid. Its
  traffic arrives at the proxy from that uid, so it is attributed and gated like
  Bash. The operator take-over is unaffected (server-side CDP pipe).
- stdio MCP servers: per run, run as the run's uid. HTTP/SSE MCP servers are
  reached by the server (uid 0), unaffected.
- MCP discovery and the isolation self-test: uid 10001, proxy-only.

### 5.9 Capabilities

- The artex service needs `cap_add: [NET_ADMIN]` (its own netns only; no host
  firewall change, unlike egress-guard's `network_mode: host`).
- Agents must never hold `NET_ADMIN` (flush the table), `NET_RAW` (`AF_PACKET`
  bypasses netfilter; raw sockets allow spoofing) or `SYS_ADMIN` (setns, remount).
  setuid to non-zero clears them; `no_new_privs` (shim + compose) prevents regaining
  them; the shim also drops them from the bounding set. The self-test asserts
  `socket(AF_PACKET)` and `socket(AF_INET, SOCK_RAW)` fail as a task uid.
- nmap as a task uid: no SYN/raw scans (already the case today); `-sT`, `-sU`
  (unprivileged UDP is limited), `-Pn` are the working modes. ICMP ping works via
  ICMP datagram sockets when `ping_group_range` allows it (Docker default) and is
  matched by `skuid` like any socket.

### 5.10 Failure modes (all fail closed)

| Failure | Behaviour |
|---|---|
| nft missing, kernel too old, no `NET_ADMIN` | flag `on`: server starts, every agent process start is refused with a clear error. `audit`: logged. |
| Initial `Render` fails | same as above; no agent process starts before the table and the stub are up. |
| `RenderTaskUpdate` fails (approval) | the transaction is atomic: the old set stays, the new pin is not effective; surfaced in the approval UI, retried. |
| `RenderTaskUpdate` fails on a revocation | fall back to `RenderTaskRemove` (uid closed); if that fails, reap the uid and pause the task. |
| Table flushed/changed by someone else | watchdog (10 s) compares `nft -j list table` with the last render; re-applies, alerts. Only root with `NET_ADMIN` can do it. |
| Server crash | kernel state persists with the last ruleset; on restart a full `Render` from the DB runs before any agent process. |
| Proxy or DNS stub down | connections fail (the uid can reach nothing else). |
| uid range exhausted | new runs refused; no fallback to a shared uid. |
| SocketOwner lookup fails | connection refused. |

### 5.11 Rollout

`ARTEX_TASK_ISOLATION=off|audit|on`

- `off` (default initially): today's behaviour (single executor uid, no table).
- `audit`: per-task uids, proxy attribution with "would block" logs, ruleset with
  `Config.Audit` (every reject becomes log+accept). For calibration with the real
  tools.
- `on`: enforce. Refuses to start if prerequisites (section 5.10) are missing.
- After a release in `audit` with clean logs, make `on` the default for new installs.

## 6. Decisions that need the owner's input

| # | Question | Recommendation |
|---|---|---|
| D1 | uid range and reuse | 20000-29999, gid = uid, quarantine reuse after reap + file sweep. Anything above 65535 breaks rootless/Podman/userns-remap. |
| D2 | DNS mode | Redirect to an ARTEX stub (logs, rate limits, works with tools' own resolvers). Accept DNS exfiltration as residual risk. |
| D3 | Name-only / CDN pins for direct tools | Proxy only in v1; firewall sets hold approved IPs only. Optional later: allow-by-DNS-answer for names an operator flags, scoped to the task and bounded by TTL. Do not copy egress-guard's "any subdomain of a scope suffix". |
| D4 | Unlisted direct TCP: reject or redirect to the transparent listener | v1 reject. Phase 5: redirect policed-uid TCP that matches no set to the transparent listener (IPv4), which gates per task and *raises an approval* instead of a bare error, and records raw traffic. |
| D5 | Upstream dial hook in go-mitmproxy | Vendor a small patch (`replace` directive, ~20 lines: a `DialContext` option used by `getUpstreamConn`) and offer it upstream. Alternative: chain the MITM to ARTEX's own SOCKS5 with the scope carried in-process. |
| D6 | Third-party recon sources (subfinder/bbot passive APIs, crt.sh, ...) for task traffic | An operator-edited "recon sources" exemption list applied by the proxy to task connections (seeded empty; examples in docs), instead of per-task approvals for every API. |
| D7 | Derived exemptions (LLM gateways, search) for task-attributed proxy traffic | Do not honour: agents' shells have no reason to call the LLM API; it is an exfiltration and cost channel. |
| D8 | Capture off | With isolation on, agents always get a local ARTEX proxy (a non-recording mode of the MITM listener); only the server talks to the global proxy. |
| D9 | Chat sessions | One uid per conversation (same machinery); not one shared chat uid. |
| D10 | Shared browser across tasks | Keep one instance that switches uid with the scope (today's lease model). Per-task browsers only if concurrency demands it. |
| D11 | egress-guard | Keep as an optional outer layer (it also covers the server's own traffic); update its README to point at this mechanism as the primary control. |

## 7. Test plan

Unit (done, `go test ./egressfw/`): render structure and fail-closed shape (every
chain ends in a verdict, rule order), determinism, DNS redirect, normalisation,
validation refusals (allow-all, loopback, metadata, own subnet, uid outside range,
root range, bad table name, protocol without port), update/remove transactions,
local set refresh, logging, audit mode, `/proc` address parsing, `SocketOwner`.

Integration (done): `ARTEX_NETNS_TEST=1 go test ./egressfw/ -run TestNetnsEgress -v -count=1`.
Needs `unshare --map-auto` (subuid range), `setpriv`, `ip`, `nft`, unprivileged user
namespaces; skips otherwise. 34 probes as uids 2001/2002/2003/3001 and root,
covering: own IP allowed; other task's IP denied (v4 and v6); unpinned IP denied;
port pin exact; other loopback listener denied; proxy allowed and attributed to the
right uid by `SocketOwner`; resolver allowed, port 53 elsewhere denied; uid without
chain closed; server and out-of-range uids untouched; incremental approve, add a
task, remove (twice) closes; DNS redirect catches every port-53 destination;
audit mode accepts.

To add during implementation:
- netns: established TCP connection is cut when its pin is revoked; IPv6 DNS;
  CDP-port refresh with `RenderLocal`; watchdog detects a deleted table.
- Root tests (`*_root_linux_test.go`, existing pattern): per-task uid applied by the
  bash shim, drop shim, custom tool, MCP, browser; file tools refuse another
  task's run dir; `kill`/`ptrace`/`/proc/<pid>/environ` of another task's process
  fail; reap kills a fork bomb of one uid only; layout modes after migration.
- Isolation self-test extension (`server/isolation_unix.go`): probe as a task uid
  that another task's run dir, spill, home and tmp are unreadable; that a
  non-allowed IP, the API port, the DB host and `AF_PACKET`/`SOCK_RAW` fail; that
  the proxy refuses an unpinned host for that task.
- Proxy: unit tests for attribution (uid→scope, unknown uid refused, uid 0
  passthrough), CONNECT and plain-HTTP gating, 403 with platform codes, pooled
  upstream not shared across scopes.

Real-tools matrix, run in the image with `ARTEX_TASK_ISOLATION=audit` then `on`,
target pinned vs not pinned. "Proxy env" means the tool honours `HTTP(S)_PROXY`
without flags; entries marked *verify* are expectations to confirm, not facts.

| Tool | Egress path | Pinned target | Unpinned target | Notes |
|---|---|---|---|---|
| curl, wget, git, pip, npm, apt | proxy env | via proxy, gated, recorded | 403 + approval request | registries via stored exemptions |
| python requests / urllib, sqlmap | proxy env (sqlmap: *verify*, else `--proxy`) | proxy | 403 | |
| Node 24 fetch | proxy env (`NODE_USE_ENV_PROXY=1`) | proxy | 403 | |
| nuclei | *verify* env; skills pass `-proxy` | proxy (HTTP), direct (network/DNS templates) | 403 / reject | OAST callbacks rejected unless allowed |
| httpx, katana, subfinder | *verify* env; `-http-proxy` / `-proxy` | proxy or direct | 403 / reject | own resolvers → DNS stub; subfinder sources need D6 |
| ffuf, dalfox | *verify* env; `-x` / `--proxy` | proxy | 403 / reject | |
| bbot | proxy for HTTP (*verify* config `web.http_proxy`), heavy own DNS | proxy + stub | 403 / reject | DNS volume: stub must forward fast |
| nmap `-sT`/`-sU`/`-Pn`, ncat | direct | allowed (any-port pins; port pins only those ports) | `filtered`/error fast | SYN/raw scans unavailable (no CAP_NET_RAW) |
| hydra, ncrack, ssh, sshpass, ssh-audit | direct | allowed on pinned port | rejected | |
| ping | ICMP datagram socket | allowed (any-port pin) | rejected | |
| shared browser / Playwright MCP | `--proxy-server` | proxy, attributed by uid | 403 | |
| dig/nslookup `@8.8.8.8` | port 53 | redirected to stub | redirected to stub | |
| DoH/DoT to a public resolver | 443/853 direct | rejected unless pinned | rejected | |

## 8. Phased implementation plan

| Phase | Content | Effort |
|---|---|---|
| P0 | This document and the `egressfw` prototype | done |
| P1 | Proxy task attribution and per-task gating: sock_diag `SocketOwner`, uid→scope registry (with the single uid for now = "unknown task": refuse or keep today's behaviour behind the flag), MITM addon + go-mitmproxy dial hook (D5), SOCKS5/transparent scope in ctx, CDP proxy owner check, platform 403 codes. Useful on its own: closes problem 3. | 5-7 days |
| P2 | Per-task uids: allocator table and lifecycle (allocate, reap, quarantine), identity in ctx for bash/custom tools/MCP/browser/file tools, layout and migration, per-task home/tmp/spill/scripts, umask, archive restore, self-test extension, root tests. | 8-12 days |
| P3 | Firewall wiring: `egressfw` behind `ARTEX_TASK_ISOLATION`, start-up ordering and fail-closed checks, pin/scope feeder and reconciliation, own-address/DB deny, DNS stub, `RenderLocal` for the CDP port, watchdog, compose `NET_ADMIN`, docs. | 6-8 days |
| P4 | Real-tools matrix in the image (CI job with a lab target), skill/tool wrapper updates (explicit proxy flags), audit-mode release, calibration, flip default. | 4-5 days |
| P5 (optional) | Redirect unlisted TCP to the transparent listener (D4), allow-by-DNS-answer (D3), google/nftables netlink backend, IPv6 for the transparent listener. | 5-8 days |

Total for P1-P4: roughly 23-32 engineer-days.
