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
  active|draining|quarantined|released|free, allocated_epoch, allocated_at,
  released_at, released_epoch, state_reason, draining_at, quarantined_at,
  release_attempts)`, unique on the scope among active, draining and quarantined
  rows (a scope that runs again after a release gets a new uid; P1c added the
  draining and quarantined states, migration `0021`). The allocation is persisted: files on the data volume carry the
  uid. The scope columns have no foreign key: deleting a task must not delete the
  row, or the uid would look never used (migration `0020_exec_identities.sql`).
- The range is validated at start-up: it must stay below 65534 (nobody and the
  16-bit map), above the system ids 0-999, and clear of the legacy executor uid
  and gid; a retained uid (active, draining or quarantined: each may still have
  processes and files) outside a changed range refuses the start (P1c).

**Reuse policy (D1): no reuse during the container's lifetime.** A uid's traces
are not all enumerable. Files can sit in any writable mount (`<data>`, `/tmp`,
`/var/tmp`, `/dev/shm`, the container's writable layer, `$HOME`-like paths of
the image); SysV shared memory, semaphores and message queues survive their
creator; POSIX message queues cannot even be listed without mounting the mqueue
filesystem, which needs `CAP_SYS_ADMIN`. Proving "nothing of uid N remains" while
the container runs is therefore not reliable, so it is not attempted:

- Allocation is monotonic within an *epoch*. The epoch is the container's life,
  identified by the IPC namespace inode (`/proc/self/ns/ipc`), the kernel boot id
  and the start time of PID 1; it changes on every container start. (Clarified in
  P1a: not the *server's* start time. In the image PID 1 is `start.sh`, which
  relaunches a crashed server inside the same container, and `/dev/shm`, SysV IPC,
  `/tmp` and orphaned agent processes survive that relaunch.) A uid released in
  the current epoch is never handed out again in it. A new uid is the lowest one
  never used; a `free` one is taken only when none is left.
- At a new epoch, `/dev/shm`, `/dev/mqueue`, SysV IPC and all processes are gone
  (tmpfs and the IPC namespace die with the container). What persists is the data
  volume and the container's writable layer (`/tmp`, `/var/tmp`, any writable path
  of the image when the container is restarted, not recreated). A uid released in
  an earlier epoch becomes `free` only after a sweep of every writable mount listed
  in `/proc/self/mountinfo` (excluding read-only, `proc`, `sysfs`, `devpts`,
  `mqueue`, `tmpfs` that start empty) finds no inode owned by the uid or its gid
  (`find <mnt> -xdev \( -uid N -o -gid N \)`). The sweep runs at start-up before any
  agent process, in the background for large volumes; until it finishes those uids
  stay `released`.
- Recommended compose hardening that makes the sweep small and the guarantee
  stronger: `tmpfs: [/tmp, /var/tmp]` and, once verified with the tools,
  `read_only: true` for the root filesystem.
- Exhaustion (10 000 allocations in one epoch): new runs are refused with "restart
  ARTEX to recycle executor ids"; nothing falls back to a shared uid.

Release (task stopped for good, deleted or archived; conversation deleted), in
order: (1) close the network: `RenderTaskRemove`, connection-registry teardown and
conntrack flush (section 5.7.1); (2) reap: a shim mode `__artex-exec-reap <uid>`
drops to the uid and calls `kill(-1, SIGKILL)` until `ESRCH` (kill -1 reaches
exactly that uid's processes, forks included), then verifies no `/proc/<pid>`
has that real, effective or saved uid; (3) cleanup (P1c: mandatory, verified,
and a failure quarantines the uid; see "P1c status" in 5.11): remove SysV objects owned by the uid (`/proc/sysvipc/{shm,sem,msg}` +
`IPC_RMID`), and its inodes under the *disposable roots* only (`/tmp`,
`/var/tmp`, `/dev/shm`, the mqueue mounts, and the uid's own home, temp and
script directories); every other writable mount is scan-only, and an inode of
the uid there quarantines the release instead of being deleted;
(4) run dirs removed, or re-owned `root:root` on archive; (5) state `released`
with the current epoch. A task that is merely paused keeps its uid.

- Archive restore (`task_archive_package.go:246`) allocates a new uid and chowns to it.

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
| `<data>/exec-homes/<uid>` | `T:T 0700` (per task; caches are per task; P1b: `exec-homes`, see below) |
| `<data>/exec-tmp/<uid>` | `T:T 0700`, exported as `TMPDIR` |
| `<data>/exec-scripts/<uid>` | `root:T 0750`, scripts `0640` |
| `<data>/browser-profiles/<scope>` | `T:T 0700` |
| Norma output (`$TMPDIR/norma/<session>`) | `root:T 0750`, files `0640` (P1c: files stay `root 0600`; base `root:root 0711`) |

The server (root) keeps reading everything through `CAP_DAC_OVERRIDE` (Docker
default). Agent processes get umask `007` from the shims. (P1b: the server's own
umask stays `002`; see "P1b status" in 5.11.) Migration with the flag on: one pass that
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
		meta l4proto { tcp, udp } ip daddr . ip protocol . th dport @t20001_port4 accept
		meta l4proto { tcp, udp } ip6 daddr . ip6 nexthdr . th dport @t20001_port6 accept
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
- No `ct state established accept`: every outgoing packet is judged against the
  current sets, so after a revocation the next packet of an established direct
  flow is rejected. That alone leaves the socket open, inbound data arriving and
  NAT bindings in conntrack; section 5.7.1 adds the teardown.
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

- On accept, each listener calls `SocketOwner(peer, local)` (a
  `NETLINK_SOCK_DIAG` exact-tuple query since P2a; the prototype read
  `/proc/net/tcp{,6}`). The uid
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
- SOCKS5 UDP: every datagram's source socket must be owned by the uid of the
  association's control connection (`udp_diag`). Like the CDP owner check it
  protects the ownership of an association, not a target decision, so it is
  enforced in `audit` too (owner decision, PR #26): an explicit exception to
  "audit refuses nothing", the only other one besides the CDP check.
- The untasked executor (uid 10001) is refused by the proxies in `on` (owner
  decision, PR #26): a flow that needs the network gets its own identity and
  policy, or is done by the server (uid 0); no narrow allowance for 10001.
- Route immutability (recording proxy): a decision is taken for one egress
  route (direct to the approved addresses, or through the global egress proxy,
  where pins are name-only) and holds only for it. The admission carries the
  route generation; the upstream proxy lookup and the dial hook use it and fail
  when the generation changed; a client connection is pinned to the generation
  of its first admission, so no `ServerConn` or pooled connection of another
  generation is reused; changing the global proxy closes the gated client
  connections of the previous generation.
- The pace marker keeps working unchanged (user name of Proxy-Authorization).

#### 5.7.1 Revocation closes existing connections

Removing a set element stops new direct connections, but every proxied flow has an
upstream socket owned by the server (uid 0), which the firewall never polices: an
open CONNECT tunnel, an intercepted or passthrough TLS flow, a pooled plain-HTTP
upstream, a SOCKS5 TCP stream or UDP association, or a transparent flow would keep
going. A **per-scope connection registry** in the server closes them.

- Entry: `{scope, kind (connect-intercept | connect-passthrough | http | socks-tcp |
  socks-udp | transparent), target host:port, upstream IPs, pin id or exemption,
  client conn, upstream conn / UDP relay socket, opened_at}`. Registered when the
  gate admits the flow (MITM `ServerConnected` / the dial hook of D5, SOCKS5 CONNECT
  and UDP ASSOCIATE, transparent accept), removed on close. Plain-HTTP upstream
  connections are never pooled across scopes (pool key includes the scope).
- Pending admissions are covered too (owner decision, PR #26): an admission
  exists from the gate's decision, not from the dial. A client can get an
  admission, trickle its body or wait out the pacing, let the revocation pass
  and only then reach the dial hook; registering at `ServerConnected` would miss
  it. The entry (or a revocable generation the admission carries and every dial
  re-checks, as the route generation already is) must exist from the decision
  on, and a revocation must invalidate admissions that have not dialled yet.
- Triggers and what they close:

  | Event | Closes |
  |---|---|
  | pin revoked | entries of that scope admitted by that pin |
  | pin superseded with new IPs | entries whose upstream IP is not in the new set |
  | exemption removed / recon-source removed | entries admitted by it, all scopes |
  | company scope or asset block rule changed | entries of the scopes it applies to that the gate now refuses (re-check each entry) |
  | task stopped, paused, deleted, archived; conversation deleted | every entry of the scope |
  | uid released, isolation turned off | every entry of the scope |

- Close = close the upstream socket and the client socket (the client sees
  EOF/RST); a SOCKS UDP association closes its control TCP connection and its relay
  socket. Each close is logged with the event that caused it.
- Ordering on revocation: DB change → gate caches invalidated (new flows refused) →
  `RenderTaskUpdate` → registry close → direct-flow teardown. The approval UI
  reports what was closed.

Direct flows (the agent's own sockets):

- Each task chain marks the new flows it judges: `ct state new ct mark set <uid>`
  (rendered by `egressfw` in P3; a literal per chain: the image's nft 1.0.6
  refuses `ct mark set meta skuid`). On revocation, after the set update:
  `conntrack -D --mark <uid> [-d <ip>]` (netlink in production) drops the entries
  and their NAT bindings, so no later rule can treat them as established; and the
  task's sockets to the revoked addresses are destroyed with `SOCK_DESTROY`
  (`NETLINK_SOCK_DIAG`, what `ss -K` does; needs `CONFIG_INET_DIAG_DESTROY`).
  Where `SOCK_DESTROY` is unavailable, outgoing packets are already rejected, so
  the flow is dead from the agent's side; on task stop the reap ends it anyway.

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
| `RenderTaskUpdate` fails on a revocation | fall back to `RenderTaskRemove` (uid closed); if that fails, reap the uid and quarantine it operationally (spawns refused until a reconciliation; the task's lifecycle state is unchanged). |
| Table flushed/changed by someone else | watchdog (10 s) compares `nft -j list table` with the last render; re-applies, alerts. Only root with `NET_ADMIN` can do it. |
| Server crash | kernel state persists with the last ruleset; on restart a full `Render` from the DB runs before any agent process. |
| Proxy or DNS stub down | connections fail (the uid can reach nothing else). |
| uid range exhausted | new runs refused; no fallback to a shared uid. |
| SocketOwner lookup fails | connection refused. |
| Registry close or conntrack flush fails on a revocation | retry; if still failing, reap the scope's uid and quarantine it operationally (spawns refused until a reconciliation; no flow outlives a revocation). |

### 5.11 Rollout and rollback

Two pieces of state: the flag `ARTEX_TASK_ISOLATION=off|audit|on` (enforcement)
and the persisted **layout** (setting `exec_layout = shared|per-task`, which says
who owns the run directories). The first start with `audit` or `on` migrates the
layout to `per-task` (section 5.3). After that, `off` only turns enforcement off;
it keeps the per-task identities, because running every task as 10001 again would
leave their directories (`root:T 0750`, files `T:T`) unreadable to the agents.

| Layout | Flag | Identities | Proxy gating per task | Firewall + DNS stub |
|---|---|---|---|---|
| shared | off | uid 10001 (today) | no (today) | none |
| per-task | off | per-task uids | no (today's gate) | table removed |
| per-task | audit | per-task uids | log "would block" | `Config.Audit` (log, accept) |
| per-task | on | per-task uids | enforced (P2b; `on` accepted from P4a) | enforced |

| Transition | Allowed | What happens |
|---|---|---|
| shared/off → audit or on | yes | one-time layout migration, then the new mode |
| per-task: off ↔ audit ↔ on | yes, at restart | enforcement changes only; nothing is re-owned |
| per-task → shared | only via `artex isolation revert-layout` | requires no running task and no draining or quarantined uid (P1c); reaps all task uids, re-owns run dirs, spill, homes and profiles to the 10001 layout (`shareRunDirs`, `execpriv_unix.go:466`), clears `exec_identities`, sets `exec_layout=shared`; refuses while the flag is not `off` |
| per-task + older binary | no | an older binary does not know the layout: run `revert-layout` before a downgrade; the new binary records the layout version so the refusal is explicit |

`on` refuses to start if the prerequisites in section 5.10 are missing.
An unknown flag value refuses the start (a typo must not mean `off`). The
explicit "older binary" refusal works from the first binary that reads
`exec_layout` (P1a) onwards: binaries from before it ignore the setting, which is
why `revert-layout` must run before such a downgrade.

Interim state while P1 is split (P1a; historical, from P4a the build migrates
and an explicit `on` is accepted): the build cannot migrate the layout and
cannot enforce, so `on` is refused, and `shared` + `audit` allocates and records
per-task uids while the layout stays `shared` and nothing is re-owned or run
under them (logged as `layout_migration=deferred`). The first build that can
migrate performs the 5.3 migration at its first `audit`/`on` start, reusing the
uids already recorded. After a
release in `audit` with clean logs, `on` becomes the default for new installs
(fresh installs start directly in `per-task`).

P1b status (implemented; `server/tasklayout*.go`, `agent/execscope.go`). The
first `audit` start migrates (`ApplyTaskLayout`): one pass gives every scope with
an active uid its directories, allocates a uid for each *open* task (status
`running`, paused or queued) that has none, makes every other task and
conversation directory root-only, and only then records `exec_layout=per-task`.
Every step sets an absolute owner and mode, so the same pass runs at every start
with the per-task layout (as `shareRunDirs` does for the shared one) and a crash
midway is repaired by the next start. A scope that gets a fresh uid later (a closed
task that runs again, an archive restore) takes its directories over at that
allocation. Clarifications and deviations found while implementing:

- Identity per spawn. The Bash shim no longer finds `ARTEX_EXEC_UID/GID` in the
  server's environment: each run's `BashEnv` carries its scope's ids, and the
  server sets only the *policy* process-wide (`ARTEX_EXEC_LAYOUT`,
  `ARTEX_EXEC_UID_RANGE`, `ARTEX_EXEC_LEGACY`, the home and temp roots). Only the
  server starts a shim as root, so only its environment can make a shim switch
  uid; a shim started by an agent process cannot leave that process's uid. The
  shims refuse root, a gid other than the uid, any uid outside the range, and the
  untasked 10001 for Bash; the drop shim (argv identity, chosen by the server)
  accepts 10001 for the untasked uses (MCP discovery, the self-test, the
  operator's browser profile). HOME, XDG_CACHE_HOME and TMPDIR are derived from
  the uid, never taken from the caller. A run without a task or session gets the
  untasked uid for custom tools and MCP; the file tools refuse it.
- Homes live in `<data>/exec-homes/<uid>`, not `exec-home/<uid>`: the untasked
  executor keeps `exec-home` (10001, 0700) untouched, so neither the migration
  nor `revert-layout` has to move it.
- Hard links. A file with other hard links is never re-owned in place (the
  other names may sit in another task's directory or outside the data
  directory). When its owner is an executor identity (10001, a uid of the
  range, or for `revert-layout` any uid `exec_identities` handed out), whose
  content agents could read already, the link is broken: the content is copied
  to a new inode next to it (created `O_EXCL|O_NOFOLLOW` relative to the open
  parent), given the scope's owner and mode, synced, and `renameat` replaces
  the name; the other names keep the old inode untouched. A crash before the
  rename leaves only the `.artex-relink-*` copy, removed by the next pass. A
  hard-linked file of root or a foreign uid (only possible with
  `fs.protected_hardlinks=0`; copying it could leak content no agent could
  read), or a hard-linked symlink, socket or fifo, fails the pass: the error
  names the path, the layout is not recorded, and the next start retries once
  the operator removed the link. Copying, not failing, is the default because
  agents legitimately make hard links inside their own tree (`git clone` of a
  local repository), which would otherwise block every start.
- Server umask stays `002`. Other tasks are kept out by the `root:T 0750`/`0711`
  parents, not by file modes (the migration also strips "other" bits from what it
  re-owns), while a server-wide `007` would hide what agents must read and the
  server writes at run time (skills created by `create_skill`, a regenerated
  capture CA certificate).
- Norma's background-task output (`$TMPDIR/norma/<session>`) is unchanged: its
  files are `root 0600` (read back through TaskOutput), so only the session
  directory names are visible to other uids. Moving it to `root:T 0750` needs a
  Norma hook for the session directory (P1c).
- Release (P1b part): task delete, task archive and conversation delete reap the
  uid (`__artex-exec-reap`: drop to the uid, `kill(-1, SIGKILL)` until only
  zombies or nothing is left, then `/proc` is checked for a live process with that
  real, effective or saved uid) and mark it released. The `/proc` check fails
  closed: only a process gone meanwhile (`ENOENT`, `ESRCH`) is skipped; a
  permission or I/O error, or a status without its `Pid` (matching the
  directory), `State` or four-field `Uid` line, makes the reap unverified (the
  reap child, which may not read every status as the dropped uid, leaves that
  verdict to the server's check as root). If the reap cannot be
  verified the uid stays active (bound to a gone scope, never reused). Completed
  tasks keep their uid: they can be resumed. The IPC, `/dev/shm` and temp cleanup
  and the writable-mount sweep are P1c.
- Self-test. With the per-task layout a second probe runs after the migration:
  as task uid A through the Bash shim it must write its own run directory and must
  not read, write or list task uid B's run directory and spill, signal or read
  `/proc/<pid>/{environ,mem}` of a process of B, or read the server's secrets; the
  file tools as A must not open B's files. A and B are the two highest never-used
  uids of the range, borrowed for the probe: their processes are reaped and
  verified gone and their scratch directory removed, so they stay allocatable.
- `revert-layout` marks the active `exec_identities` rows released instead of
  deleting them, keeping the no-reuse rule of 5.1 for files those uids may have
  left outside the data directory.
- Mutual exclusion of `revert-layout` and servers: a Postgres session-level
  advisory lock (key 7337741012) on a connection kept out of the pool. Every
  server takes it at start-up, before the isolation state is read, and holds
  it for its lifetime: *shared* only with the shared layout and isolation
  `off` (several servers may share one database, as other parts of ARTEX
  allow), *exclusively* otherwise (P1c, see "Several servers" below);
  `revert-layout` takes it *exclusively* with
  `pg_try_advisory_lock` before anything else, so it fails fast with "a server
  is running against this database" while any server is up, and a server does
  not start while `revert-layout` runs. A lock file in the data directory was
  rejected: it would not see a server in another container using the same
  database. The server pings the lock session every 15 s and takes the lock
  again on a new session if the old one died (a database restart); if
  `revert-layout` took it in between, the server shuts down (exit 1).
- Allocation needs a real scope. `exec_identities` has no foreign key, so the
  allocation itself checks the scope: `AllocateExecIdentity` locks the task row
  (any state: an archived task keeps its row and gets a uid back at its
  restore) or the conversation row `FOR KEY SHARE` in its transaction and
  fails with "no such task or conversation" otherwise; a concurrent delete
  waits for the commit and then releases the uid. On top of that the task paths
  (admission, `Engine.Run`, task chat) allocate only for a task the Manager
  still holds (not deleted or archived), and `/api/browser/start` answers 404
  for an unknown or deleted task or conversation before allocating, so an
  invented id cannot use up the range.
- Testing a *command*-kind custom tool from the UI has no scope, so under the
  per-task layout its Bash is refused (script tools run as the untasked uid).
- The CDP token check by socket owner stays in P2 (a `TODO(P2)` marks it in
  `sharedbrowser_cdp_proxy.go`).

P1c status (implemented; `server/taskrelease*.go`, `db/exec_identities.go`,
migration `0021_exec_identity_release.sql`, `execid/sweep*.go`,
`agent/normadir*.go`). The release of a uid follows the order the owner set in
the review of PR #16; any failure leaves the uid *quarantined*, never active and
never released.

- States and transitions (migration 0021; every other change is refused by the
  database functions): no row → `active` (a never-used uid), `free` → `active`,
  `active` → `draining` (release begins), `quarantined` → `draining` (retry),
  `draining` → `released` (every step succeeded) or → `quarantined` (a step
  failed, `state_reason` = `<step>: <error>`), `released` → `free` (sweep of a
  later epoch). `active` → `released` directly only through `revert-layout`.
  New columns: `state_reason`, `draining_at`, `quarantined_at`,
  `release_attempts`. The unique indexes and the scope check now cover every
  *held* state (active, draining, quarantined): one per scope. A quarantined
  row needs a reason; `released`/`free` need their epoch.
- Order. (1) `beginScopeRelease` marks the scope as releasing in the process (a
  map under the identity cache's lock, so a lookup racing the release cannot
  re-cache the uid) and the row `draining` under the allocation advisory lock,
  *before any teardown*; if that fails nothing is torn down and the delete or
  archive is refused. (2) Stop-and-join: task delete and archive cancel the main
  agent, wait until no planner/worker/chat operation is in flight, drain the side
  questions, delete, then `Engine.StopTask` joins the task's goroutines;
  conversation delete (single and batch) cancels the chat run and side
  questions and waits for both to return. (3) Reap and verify (P1b). (4) IPC: a
  child dropped to the uid (`__artex-exec-ipcrm <uid> <mqueue mounts>`) removes
  every SysV shm/sem/msg object whose owner or creator is the uid (IPC_RMID
  needs the owner, the creator or `CAP_SYS_ADMIN`, which Docker does not grant)
  and unlinks its queues in every mounted mqueue filesystem; the server then
  re-reads `/proc/sysvipc` as root and fails the step if any object still
  carries the uid as owner, creator, uid or gid. (5) Files: `exec-homes/<uid>`,
  `exec-tmp/<uid>`, `exec-scripts/<uid>` removed; the scope's directories made
  root-only (`disownScope`, the P1b re-owner with its hard-link rules: a restore
  takes them over with a fresh uid); then one walk of every writable mount
  applies the destructive policy below. (6) `released` with the epoch.
- Destructive policy (owner review of PR #17). The release deletes only under
  roots that are explicitly disposable and controlled by ARTEX; the list is
  `execid.DisposablePaths` plus the mqueue mounts (`execid.DisposableRoots`):
  - `exec-homes/<uid>`, `exec-tmp/<uid>`, `exec-scripts/<uid>` of the data
    directory: made by ARTEX for that uid alone (`<uid> 0700`, `<uid> 0700`,
    `root:<uid> 0750` under root-owned parents), so only the uid and the server
    can have put anything there; removed whole.
  - `/tmp` and `/var/tmp`: the world-writable sticky scratch directories of the
    container, where any uid can leave files and nothing of the operator is
    kept.
  - `/dev/shm`: the tmpfs of POSIX shared memory, volatile scratch.
  - every writable `mqueue` mount: POSIX message queues are files of their
    creator there, kernel objects rather than data.

  `/tmp`, `/var/tmp` and `/dev/shm` count only when the filesystem holding them
  (their own mount, or the mount they lie in) is the container's root
  filesystem or a writable tmpfs: a `/tmp` bind-mounted from a host or operator
  volume, or `/var/tmp` on a volume mounted at `/var`, is an operator mount and
  so scan-only. A disposable root itself is never removed, only what it holds.
  The decision is **mount-aware** (`execid.Disposable`): a path is disposable
  only when it lies inside an approved root *and* is held by the same mount
  that holds that root. A mount nested under an approved root (an operator
  volume at `/tmp/workspace`, a bind at `/dev/shm/vol`, a tmpfs at
  `/tmp/cache`) is another writable mount and scan-only, unless its own mount
  point is itself an approved root (a tmpfs `/tmp`, an mqueue mount). Deciding by
  path prefix alone would delete task-owned files inside such a volume
  (review of #17).
  Under them only inodes owned by the uid or its gid are removed, ownership
  checked at every level (relative to open parents, `AT_SYMLINK_NOFOLLOW`, no
  filesystem crossed, each entry re-read before its unlink): a file of another
  uid or of root inside a directory of the uid, a hard link to a foreign inode,
  a mount point, all stay, and a directory of the uid left non-empty by them is
  not removed and fails the step with its path. Every *other* writable mount
  (the data directory, `skills`, the keys, any operator or unknown volume, the
  rest of the writable layer) is *scan-only*: an inode of the uid or its gid
  there fails the step, naming the path, and is neither deleted (that would
  hide the incident) nor chowned to root (that would legitimise content
  nobody approved; owner's decision for `skills`). The operator reviews it,
  deals with it, and retries.
- Refusals. `EnsureTaskIdentity` refuses a releasing scope (in-process) and a
  draining or quarantined one (`ExecIdentityHeldError`, from the allocation
  itself), and `TaskIdentity` returns no uid for them, so every admission path
  refuses: task admission and resume, `Engine.Run`, task chat, conversation
  turns, the archive restore (`adoptScopeFiles`) and `/api/browser/start`. The
  layout pass at start-up allocates nothing for a held scope. A restore never
  gets the old uid: it waits for the release to complete and then gets a fresh
  uid that takes the files over.
- Where it runs. Delete and conversation delete answer once the work is joined
  and finish steps 3-6 in the background (the walk covers every writable
  mount); the uid stays draining meanwhile. Archive (a job) runs them inline; a
  failure there is an archive warning, the archive itself is complete. A delete
  or archive that fails after step 1 (agents still running past the drain
  timeout, a database error) quarantines the uid with the cause: a retried
  delete or archive takes it over (quarantined → draining).
- Range change. A start whose `ARTEX_TASK_UID_RANGE` would leave a retained
  uid (active, draining or quarantined) outside it is refused, listing the uids
  and their states: a draining or quarantined uid is a release not finished and
  may still have processes, which the firewall of the new range would not
  police.
- Several servers. The release only reaches the local PID namespace and
  filesystem, so until servers coordinate a server holds the instance lock
  *exclusively* whenever the per-task layout is stored (an unknown layout
  included) or the mode is `audit` or `on`: a second server, in any mode, fails
  to start ("a server must be the only one on its database"), and so does a
  per-task server next to running shared/off servers. With a shared lock the
  layout is read again once held, and the lock retaken exclusively if a
  per-task server migrated it in between. `revert-layout` still needs the lock
  exclusively and so refuses while any server runs.
- Quarantine visibility and retry. Logged with the reason; `GET
  /api/isolation/identities[?state=quarantined]` lists every uid with scope,
  state, reason, timestamps and attempts; `POST
  /api/isolation/identities/{uid}/retry` retries one. Deviation: the operator
  retry does not cancel anything, it *checks* that the scope's work has stopped
  (no in-flight operation or chat run within 2 s) and otherwise fails with
  `stop: … pause it, then retry`, leaving the uid quarantined; a quarantined
  scope cannot start new work anyway.
- Start-up. A `draining` row is a release the previous server did not finish:
  `ResolveTaskIsolation` quarantines it before any admission. After the layout,
  `StartIdentityMaintenance` (background) retries every quarantined uid with
  the full pipeline (in a new epoch the processes and IPC objects are gone by
  construction; the files are still cleaned and checked), then runs the sweep.
- Sweeper (epoch rule). A uid released in an earlier epoch becomes `free` only
  when one walk of every writable mount finds no inode owned by it or its gid,
  no process has it as real, effective or saved uid, and no SysV object
  carries it; any walk or read error proves nothing (all stay released).
  Writable mounts are those of `/proc/self/mountinfo` that are not read-only
  (mount or superblock) and not a kernel pseudo filesystem (proc, sysfs,
  devpts, cgroup, ...); every mount point is skipped inside its parent and
  walked as its own root. Deviation: tmpfs and mqueue are walked too (an empty
  tmpfs costs nothing; mqueue holds POSIX queues as files of their owner).
- "Stopped for good" is task delete, task archive and conversation delete
  only. The terminal task states (`done`, `failed`, `timeout`) keep their uid:
  a finished task can be resumed or have goals reopened, and the uid is then
  needed for its files. Pausing keeps the uid, as before.
- `revert-layout` refuses while any uid is draining or quarantined, listing
  each (uid, scope, state, reason) and pointing to the start-up retry and to
  `POST /api/isolation/identities/{uid}/retry`: the rollback would leave those
  releases unfinished with no per-task server to finish them. Otherwise it
  reaps the active uids and releases them.
- Norma output, without changing `third_party/norma`: around
  `agentcore.NewSession` the server makes `<TMPDIR>/norma` `root:root 0711`
  (anything an agent uid put at that path first is removed: the server writes
  the output files there as root, so a squatted directory or symlink would let a
  uid redirect those writes) and the session directory and its `tasks/`
  `root:T 0750`. The output files stay `root 0600` (opened by the server; the
  agent process only gets the descriptor), stricter than the table's `0640`.
- Not covered and left for P2/P3: step (1) of the release list above (close the
  network: `RenderTaskRemove`, connection registry, conntrack) does not exist
  yet; it goes between stop-and-join and the reap. Several servers sharing one
  database with per-task isolation are refused at start (exclusive instance
  lock, above) rather than coordinated. The walk of every
  writable mount runs at every release; on a large data volume that is slow
  (it runs in the background, the uid stays draining). The shared browser is
  not told when the reap kills its process (unchanged from P1b).

P2a status (implemented; `egressfw/sockowner*.go`, `traffic/attribution.go`,
`server/trafficattrib.go`, `intercept/target_dryrun.go`,
`server/sharedbrowser_cdp_proxy.go`). Attribution and observation only: no
agent traffic is refused on it yet, except at the CDP proxy.

- `SocketOwner` asks `NETLINK_SOCK_DIAG` for the one TCP socket with the exact
  4-tuple (`inet_diag_req_v2`, no dump, `INET_DIAG_NOCOOKIE`; an IPv4 pair,
  v4-mapped included, as `AF_INET`, which also finds dual-stack sockets), on a
  fresh netlink socket per lookup with a 1 s receive timeout. It fails closed:
  any error, an answer for another tuple (the kernel's exact lookup falls back
  to a *listener* on the source address and port), a socket that is not a
  connected client (`LISTEN`, `TIME_WAIT`, `SYN_RECV`/`NEW_SYN_RECV`: their uid
  reads 0, i.e. "the server"), an orphan (inode 0) or more than one answer is
  an error, and the caller treats it as "owner unknown". The `/proc/net/tcp`
  fallback of the prototype is not kept: it scans every socket of the
  namespace, and the only case it would cover (no `tcp_diag` in the kernel)
  is reported at start-up instead (`ProbeSocketOwner`, logged as an error; P2b
  must refuse `on` there). Non-Linux builds get a stub (`ErrUnsupported`).
- uid → scope (`taskIdentities.scopeOfUID`): only an *active* identity maps
  to its task or conversation. uid 0 is the server, the legacy executor
  (10001) is "untasked", and everything else is *unattributed*: a uid whose
  release runs in this process, a draining, quarantined, released or free
  row, no row, a uid outside the range. A reverse index next to the identity
  cache (validated against it on every read, so a release that drops the cache
  entry unattributes the uid at once) and a 5 s negative cache (cleared by an
  allocation) keep the database off the connection path.
- Listeners (`traffic.Attributor`, installed by `StartTrafficAttribution` only
  in `audit`/`on` with the per-task layout; with `off` nothing is installed
  and no lookup runs). Recording proxy: looked up once per client connection
  at its first request (`Requestheaders`, in the connection's goroutine, not
  in go-mitmproxy's accept loop, which calls `ClientConnected` inline), kept
  by `ClientConn.Id` until `ClientDisconnected`; CONNECT and plain-HTTP
  requests are reported, requests inside an intercepted tunnel are not
  reported again. No go-mitmproxy patch was needed for this:
  `ClientConn.Conn` exposes both addresses (the dial hook of D5 is still
  P2b). SOCKS5 CONNECT and UDP ASSOCIATE (the owner of the control
  connection; each new destination of an association reported once, from a
  seen-set of 256 destinations; past that, every datagram to a destination
  not in the set is reported, the audit log's rate limit folding the repeats,
  so no forwarded datagram goes unobserved) and the
  transparent listener put the attribution in the dial / association context
  (`traffic.WithAttribution`). The transparent listener looks the owner up
  with the *original* destination: a redirected client socket is connected to
  it, not to the listener.
- Traffic store: `exchanges`, `raw_tcp_streams` and `raw_udp_datagrams` got
  nullable `task_id` and `conversation_id` (partial indexes), added at open by
  an idempotent `ALTER TABLE` when missing; only attributed connections set
  them (the scope columns issue #15 needs). The traffic archive (task
  archive's `traffic.json`) is version 3: each exchange carries `task_id` /
  `conversation_id` (omitted when NULL) and a restore writes them back, so an
  attributed exchange stays attributed. v1/v2 archives still import, with
  NULL scope (scope fields in them are ignored). The hot row still wins
  (`INSERT OR IGNORE`): a restore never changes a live row's scope. Only
  exchanges are archived; raw TCP/UDP captures are not (unchanged).
- Audit log (`[isolation/audit]`, slog). Task connections, Info:
  `task connection listener=connect|http|socks-tcp|socks-udp|transparent
  uid=… scope="task N"|"conversation N" dest=host:port would=allow|block|unknown
  [code=…] [cover=pin|name_only|stored|derived|gate_off] [reason=…] repeats=N`.
  `would` is a dry run of the scope's target gate (`DryRunTarget`: block
  rules, exemptions, pins, cached DNS; no decided row, no first-use record,
  no approval request, no dial), with D7 applied (a target covered only by a
  derived exemption is `block`, `cover=derived`) and `unknown` for a scope
  this server does not hold. Anomalies, Warn: `unattributed connection
  listener=… owner=unattributed|unknown [uid=…] dest=… reason=… repeats=N`.
  Server and untasked connections are not logged. Rate limits: one line per
  (owner, uid, listener, destination) per minute (the next one carries the
  folded count), at most 20 lines/s per process, a 1024-event queue that
  drops rather than blocks; dropped and rate-limited counts are logged once
  per minute.
- CDP proxy (enforced whenever the per-task layout is in force, in every
  mode): each token records the uid the browser ran as when it was issued; a
  request is served only when its client socket is owned by root or by the
  uid the browser currently serves, which must also be the token's uid. Any
  other owner, or a failed lookup, gets 403 with a valid token; an open
  WebSocket session ends at its next message once the browser switched uid.
- Seams left. P2b (gating): `sink.Requestheaders` / `sink.attribute`
  (`traffic/pace.go`), `socks5Server.handleConn` and
  `transparentServer.handleConn` carry `TODO(P2b)` markers; the dial contexts
  carry the `Attribution`, which `Manager.scopeTarget` maps to the
  `intercept.TargetScope` `DialSOCKS5` needs; the SOCKS5 UDP relay still pins
  the first datagram source of the client's IP and should check that
  socket's owner (sock_diag UDP). P2c (registry): the same accept/dial points,
  keyed by `Attribution.Scope`.

P2b status (implemented; `third_party/go-mitmproxy`, `traffic/gate.go`,
`intercept/target_task.go`, `server/trafficgate.go`,
`server/recon_sources.go`, `egressfw/sockowner*.go`, migration `0022`).
Per-task gating of every agent-facing path, enforced only in `on` (accepted
at start-up from P4a, still an explicit opt-in).

- Enforcement semantics. The flag table above holds: `audit` logs ("would
  allow/block") and refuses nothing, `on` enforces. `on` stayed refused at
  start-up (`isolationEnforcementAvailable = false`) until P2c (connection
  registry and teardown: without it an admitted flow outlives a revocation)
  and P3 (firewall: without it a process bypasses the proxies) landed; P4a
  accepts an explicit `on`. There
  is no separate switch that enables proxy gating on its own; the enforcing
  code is installed by `StartTrafficAttribution` in `on` only and exercised
  by tests, which install the gate directly. Two checks are on whenever
  attribution is (audit and on), like the CDP owner check: the SOCKS5 UDP
  datagram owner check (below) and nothing else.
- D5: go-mitmproxy v1.9.2 is vendored unchanged (one commit, byte-for-byte
  `diff -r` against `go mod download -json` `Dir`, h1 sum and upstream
  commit in the commit message), then one patch commit (~90 lines in
  `proxy/`, plus a test): `Proxy.SetUpstreamDialer` (every direct upstream
  connection to a target, given the client's `ConnContext`; connections to
  an upstream proxy are still dialled by the library); with a dialer, a
  request that bypasses its connection's `ServerConn` uses a client of its
  own client connection instead of the proxy-wide shared one; an addon may
  answer a CONNECT in `Requestheaders` (refusal as an HTTP status). Without a
  dialer behaviour is unchanged.
- Decision and dial (`intercept.AdmitTaskConnection`, `DialAdmitted`): one
  fresh lookup per decision and the connection goes to exactly the addresses
  compared, also for a name-only pin (no second resolution between decision
  and dial; a rebinding answer is never reached). D7: derived exemptions do
  not admit task traffic (the target is resolved and goes through the pins).
  Stored exemptions (package registries) still admit, proxy only. Name-only
  is decided by the proxy's own situation (it forwards through the global
  egress proxy), not by the in-process upstream-proxy check. A scope whose
  gate is off still gets the global and task block rules on the name and on
  the fresh addresses. Unpinned: the approval request is found or opened
  without waiting, refused with `TARGET_APPROVAL_PENDING`.
- Recording proxy (`traffic/gate.go`). Each CONNECT and each plain-HTTP
  request is decided in `Requestheaders`; a refusal is `403` with the code in
  `X-Artex-Platform-Code` and the model-facing text as the body. The admission
  is kept per client connection and the dial hook dials it (no second
  decision); a destination no request admitted (a rewritten host, a
  WebSocket inside a tunnel) is decided at the hook. Upstream connections
  live per client connection (`ServerConn`, the per-connection separate
  client), so they are never shared between scopes, nor between a task and
  a conversation of the same number; a plain-HTTP keep-alive connection that
  switches host gets a connection of its own instead of go-mitmproxy's reuse
  of the first host's `ServerConn`. Inside an intercepted tunnel a request
  whose URL (absolute URI), Host header (host or port) or TLS server name
  differs from the CONNECT target is refused; a mismatching SNI closes the
  tunnel after the server handshake (the ClientHello has then reached the
  approved address, no request has). Passthrough tunnels are decided at the
  CONNECT and dialled by the hook.
- SOCKS5 CONNECT, each SOCKS5 UDP datagram and the transparent listener are
  admitted and dialled through the gate instead of the listener's dialer.
- Owners (`server/trafficgate.go`): only a task or conversation with an
  active identity that this server holds passes; unknown, unattributed, the
  untasked executor (10001: MCP discovery, self-test, the operator's
  browser profile) and a scope not live here are refused with
  `TARGET_GATE_UNAVAILABLE` (5.7: "policed uid without scope or unknown uid
  -> refuse"). uid 10001 stays refused under `on` (owner decision, PR #26):
  a flow that needs the network (e.g. MCP discovery installs) gets its own
  identity and policy, or is done by the server; there is no narrow
  allowance. uid 0 is not gated.
- SOCKS5 UDP owner check: every datagram's source socket is looked up with
  `egressfw.UDPSocketOwner` (`udp_diag`; since P3d a dump of every socket
  on the source port; fail closed on any doubt) and must be
  owned by the uid of the association's control connection, before the
  source is pinned and for every later datagram, so a uid that binds the
  pinned port after the owner closed it is refused too. Refusals are
  reported as anomalies. Start-up probes `udp_diag`; without it every
  datagram is dropped. Enforced in `audit` as well: approved by the owner
  (PR #26) as an explicit exception, because it protects the ownership of
  the association, like the CDP owner check. `SO_REUSEADDR` was not an
  accepted residual but a blocker before `on`: with a port shared by sockets
  that all opted in, an exact lookup returns one socket and does not prove
  which socket sent the datagram. Closed by P3d (below).
- P3d status (intermediate hardening — the pre-`on` item stays open, see
  the checklist; `egressfw/sockowner.go`, `egressfw/sockowner_linux.go`).
  Review of #29: the lookup sees the socket table when the datagram is
  read, not the socket that sent it, so a second uid that shares the port,
  sends and closes before the lookup is attributed to the owner; binding the
  sender's uid at send time (a per-relay-port `meta skuid` rule in the P3a
  firewall, installed before the `UDP ASSOCIATE` reply) closes it. A dump
  carrying `NLM_F_DUMP_INTR` (the table changed during the walk) is refused,
  since its answer set may be incomplete. `UDPSocketOwner` enumerates every
  candidate socket instead of an exact lookup: a `udp_diag` dump
  (`NLM_F_DUMP`) of the IPv4 and the IPv6 table with `id.idiag_sport` set,
  which `udp_dump` filters in the kernel, so only the sockets of the source
  port come back; the address is filtered locally (the inet_diag bytecode
  would express "the address, the wildcard or the v4-mapped address" no
  more simply). A candidate is bound to the source address or the wildcard
  (`0.0.0.0`, `::` dual-stack, `::ffff:a.b.c.d`), connected or not; an
  IPv6-only socket (`INET_DIAG_SKV6ONLY`) is none for an IPv4 source.
  Decision, fail closed: no candidate, an orphan (no inode), an unknown
  state, a candidate connected to a peer other than the relay, a dump
  answer for another port, a truncated or malformed reply or a netlink
  error refuse; candidates of more than one uid refuse
  (`ErrAmbiguousSocket`); otherwise their one uid is returned and the relay
  compares it with the association's owner. In effect a datagram passes
  only when every socket that could have sent it belongs to the
  association's uid (several sockets of the owner sharing a port pass).
  No cache: a remembered allow would let a socket of another uid join the
  port unseen, the very gap closed here; a lookup costs about 13 us (two
  netlink round trips, `BenchmarkUDPSocketOwner`). Tests: unit tests of
  the dump request, the dump decoding and the decision table; real root
  tests in a user namespace with sockets of uids 20001 and 20002 bound to
  one port at the same time (`SO_REUSEADDR`, `SO_REUSEPORT`, both; same
  address, wildcard, dual-stack `[::]`): every datagram from that port is
  refused and the owner alone passes again
  (`TestUDPSocketOwnerSharedPortCrossUIDRoot`); `SO_REUSEPORT` alone is
  refused by the kernel across uids (port-hijack protection), which the
  test records; end to end through the SOCKS5 relay
  (`TestSOCKS5UDPOwnerSharedPortRoot`). Residual: the lookup runs when the
  datagram is read, so a socket of another uid that shares the port, sends
  and is closed before the lookup is not seen; sharing needs the owner's
  own socket to opt in (`SO_REUSEADDR`), and any overlap that is seen
  refuses.
- Route immutability (`traffic/gate.go`): the global egress proxy is a route
  generation (`egressRoute`, bumped by `SetUpstreamProxy` only when the value
  changes); each admission carries the route it was decided for (direct, or
  through the egress proxy with name-only pins) and a client connection is
  pinned to its first admission's generation. The upstream proxy lookup
  (`Traffic.upstreamProxy`, which also keys the separate client's pool on
  every request) returns the admission's route; it and the dial hook fail
  with `TARGET_GATE_UNAVAILABLE` when the current generation is another one,
  a request of a connection pinned to an older generation is refused, and
  `SetUpstreamProxy` closes the gated client connections of the previous
  generation. Failing rather than re-deciding at the dial keeps one decision
  per request; the client reconnects and is decided for the new route. The
  go-mitmproxy patch adds `ConnContextOf(ctx)` for this and, with a dialer,
  chooses a request's upstream proxy for the request as sent.
- CI runs the patch's test (`go test ./proxy -run '^TestUpstreamDialer$'` in
  `third_party/go-mitmproxy`, its own module); not the upstream suite, which
  has a failure that predates the patch (x509 error text).
- D6 recon sources: table `target_recon_sources` + `target_recon_source_log`
  (migration 0022), initially empty; API `GET/POST
  /api/target-gate/recon-sources`, `DELETE .../{id}`, `GET .../history`;
  an entry is one exact public host and one port (no wildcard, suffix,
  range, URL, port 0, private or local address; a name must pass the same
  hostname syntax as a persisted exemption, `validHostname`); approver = the session's
  JWT subject, before/after stored per change, and logged. Honoured only by
  `AdmitTaskConnection` (task traffic through the proxies), when every
  resolved address is public, after the block rules; never by the call gate
  of in-process tools and never fed to the firewall. No UI yet.
- D8: with isolation audit/on and the per-task layout, `ProxyAddr` always
  returns the local recording proxy, also with capture off; the proxy is
  then forward-only (`traffic.SetForwardOnly`: no TLS interception, nothing
  recorded or rewritten, no CA handed out). The global proxy is only the
  recording proxy's upstream. The browser MCP is re-synced at start-up.
- Seams left. P2c: admissions are made at `gateFlow`/`upstreamDial`,
  `socks5Server.dialTarget`, `resolveAndPaceUDP4` and
  `transparentServer.dialTarget` (registry entries keyed by
  `Attribution.Scope`); removing a recon source must close what it admitted
  (`TODO(P2c-2)` in `server/recon_sources.go`). P3: the firewall, then `on`.

P2c-1 status (implemented; `traffic/flows.go`, `traffic/gate.go`,
`server/trafficgate.go`, `server/taskrelease.go`). The connection registry
core and the coarse triggers.

- Registry (`flowRegistry`): every admission of the gate gets a handle at the
  decision, before anything is dialled: recording proxy CONNECT (intercepted
  and passthrough) and plain HTTP, a destination decided at the dial hook or
  the upstream proxy lookup, SOCKS5 CONNECT, each destination of a SOCKS5
  UDP association, a transparent connection. Entry: scope, kind,
  destination, opened at; it holds the client connection (for UDP the
  association's close: control connection and relay sockets) and every
  upstream connection the admission dials.
- Pending admissions: `Admission.Dial` / `UDP4` check the handle and refuse
  once it is revoked; a connection dialled while the revocation runs is
  closed when attached; through the egress proxy (dialled by the library)
  the upstream proxy lookup checks it; a UDP datagram is checked again after
  its pacing. A decision in flight during a revocation is caught by the
  scope's epoch (read before the gate is asked, compared at registration)
  and refused.
- Lifecycle: register (decision) -> attach (each dial) -> release (client
  connection forgotten, relay or association ended) or revoke (closes all,
  refuses every later dial). A keep-alive re-admission of the same
  destination takes over the earlier handle's connections.
- API: `Traffic.RevokeScope(scope, reason)`, `RevokeWhere(scope, predicate,
  reason)` (bumps the scope's epoch: decisions in flight are refused even
  when the predicate would not match them; fail closed), `Flows(scope)`.
  Each revocation is logged with its reason.
- Triggers wired (`Manager.revokeScopeFlows`): task paused, task terminal
  (`SetTaskStatus`/`SetTaskStatusGuarded`), task deleted or archived and
  conversation deleted (all through `beginScopeRelease`, right after the uid
  is marked draining, before the work is stopped), and the uid release
  (`releaseDrainingUID`, before the reap; also the retry path).
- Tests: a rewritten host is decided by the gate (pins 0423ced); per path
  (plain-HTTP keep-alive, intercepted and passthrough CONNECT, SOCKS5 TCP,
  SOCKS5 UDP, transparent) an open flow is closed by its scope's
  revocation, another scope's keeps working, a pending admission dials
  nothing, the registry is empty afterwards; the release closes the scope's
  flows while draining.
- Left for P2c-2: the fine-grained triggers of 5.7.1 (pin revoked or
  superseded with other IPs, exemption or recon source removed, block or
  scope rule changed: re-check each entry) through `RevokeWhere`; for that
  `FlowInfo` needs the pin or exemption that admitted the flow and the
  upstream IPs (the gate's `Admission` must report them), and a reused
  keep-alive upstream connection keeps the decision it was dialled for;
  isolation turned off; the approval UI report of what was closed; the
  direct-flow teardown (conntrack, `SOCK_DESTROY`) is P3. Residual: through
  the egress proxy, an upstream connection the library dialled for a
  separate-client request is not attached (it ends with the client
  connection, which is closed).

P2c-2 status (implemented; `traffic/flows.go`, `traffic/gate.go`,
`intercept/target_task.go`, `server/trafficgate.go` and the handlers). The
fine-grained triggers of 5.7.1.

- Provenance: the gate's `Admission.By` (`AdmittedBy`) reports what
  admitted a connection: cover, destination, the exact approved addresses,
  and the pin (id, version, key), the stored exemption (its key) or the
  recon source (its id); `FlowInfo.Admits` keeps it. A keep-alive
  re-admission that takes over an earlier handle's connections also takes
  over its decisions (atomically under the registry lock), so a pooled
  upstream connection stays matched by the decision it was dialled for.
- Triggers, each after the change is stored (decisions in flight are
  refused through the epochs; a revocation across scopes bumps a global
  epoch):

  | Event (hook) | Closes |
  |---|---|
  | pin revoked (`revokeTargetPin`, task and conversation) | flows of the scope admitted by the pin's key at its version or an earlier one |
  | pin superseded (`Interceptor.Decide` -> pin observer) | flows of the scope admitted by an earlier version of the key to an address the new version lacks (an approval only adds addresses today: nothing closes in practice) |
  | stored exemption removed (`targetGateSetExemptions`) | flows of every scope a stored exemption admitted that the list read after the change lacks |
  | recon source removed (`targetGateRemoveReconSource`) | flows of every scope admitted by that recon source id |
  | global asset block rule added, changed or enabled; task rule added, changed or enabled; task or conversation target gate turned on | re-check (`RecheckAll` / `RecheckScope`): each distinct decision of the affected scopes is decided again by the gate (`taskGate.Recheck` -> `intercept.RecheckTaskAdmission`: AdmitTaskConnection's decision on the admitted addresses, nothing resolved, logged or requested; without the registry lock) and every flow holding a refused one is closed, also one that adopted it meanwhile; no re-check possible: all closed |
  | isolation turned off (`SetGate(nil)`) | everything: the gate is removed, every admission is invalidated first (no pending admission dials afterwards), then the connections are closed |

- Tests: per trigger, end to end through SOCKS5 and the recording proxy
  with the server's gate and the real API (`server/trafficflows_triggers_test.go`):
  the covered active streams closed, the covered trickling requests dial
  nothing, other pins/exemptions/recon sources/hosts and the other scope
  untouched; registry-level tests for the re-check (in flight, adoption
  during the re-check, fail closed), for the isolation-off order (between
  the phases a pending admission refuses and nothing is closed yet), its
  race with a dialling admission and a decision in flight; keep-alive reuse
  (`traffic/flows_keepalive_test.go`).
- Left: no runtime path turns isolation off today (the mode is fixed at
  start-up; `SetGate(nil)` is the switch); a removed or disabled block rule
  and a gate turned off only widen, so they re-check nothing; the approval
  UI report of what was closed (not done); through the egress proxy, an
  upstream connection the library dialled for a separate-client request
  is not attached (residual of P2c-1); direct-flow teardown (conntrack,
  `SOCK_DESTROY`) is P3.

P3a status (implemented; `server/egressfirewall*.go`, `egressfw/state.go`,
compose files, Dockerfile). The per-uid firewall wired into the server; DNS
stays as today and direct-flow teardown is a seam. `on` stayed refused at
that point (the enforcing ruleset ran in tests only); accepted from P4a.

- Install. `StartTaskFirewall` (after the layout and the self-test, before
  `server.New` restores any task) renders the whole table in the container's
  netns when the layout is per-task and the mode is `audit` or `on`: every
  active uid not being released, with its pins; the policed ranges are the
  task range and the untasked executor (10001, no chain: proxies and DNS
  only). `audit` renders `Config.Audit` (log, count, accept); `on` enforces.
  Whenever the firewall is not wanted (the flag `off`, or the shared layout
  in any mode, including a deferred migration: every revert path of 5.11), a
  table left by an earlier per-task start is deleted at start-up,
  idempotently, and the log lists its chains and set elements. Every piece of
  kernel state the firewall adds lives in that one table (filter chains, the
  DNS redirect and its rate set, the relay bindings, the ct mark rule), so the
  delete leaves nothing behind; conntrack entries keep a stale mark, which no
  rule reads. A listing that fails for another reason still tries an
  idempotent delete; if that fails too, an ALERT says the table may remain,
  except in the expected case of the flag `off` without NET_ADMIN (an older
  compose: CapEff lacks CAP_NET_ADMIN, or, CapEff unreadable, nft answers
  EPERM), which is a plain notice.
  (Fixed in P4a: the shared layout used to return before the delete, review
  of #30. Tests: `TestRemoveStaleFirewall`, `TestFirewallRevertNetns`.)
- Lifecycle. `EnsureTaskIdentity` (every admission path) installs the uid's
  chain and sets (`RenderTaskUpdate`) before the uid's first process. The
  release closes the network first: `beginScopeRelease` removes the chain
  right after the uid is marked draining (best effort), and
  `releaseDrainingUID` runs a `network` step (`RenderTaskRemove`, idempotent)
  before the reap, also on a retry; if it fails the uid is still reaped and
  then quarantined (`network: ...`).
- Local listeners. The recording proxy, SOCKS5 and transparent listener (a
  wildcard bind is listed as 127.0.0.1, plus ::1 for `[::]`; a non-loopback
  bind is refused and logged), plus run-time ones: the CDP proxy registers its
  port (`firewallLocalListener`, `RenderLocal`) before it hands out an
  endpoint and removes it on close. The SOCKS5 UDP relay sockets are not
  local listeners: each is bound to its owner (next item).
- SOCKS5 UDP relay binding (owner review of #29: the `udp_diag` lookup after
  the read sees the socket table at lookup time, so a uid sharing the
  owner's source port with `SO_REUSEADDR` that sends and closes at once is
  attributed to the owner). The owner is checked when the datagram is sent:
  `traffic.RelayGuard` (`RelayPortOpened(uid, relay) (release, error)`,
  installed by `StartTaskFirewall` on Traffic; traffic imports nothing of
  the server) binds each association's relay `addr:port` to the uid of its
  control connection before the UDP ASSOCIATE reply; an error, an unknown
  owner or attribution off refuses the association (general failure, no
  relay port handed out). The release closes the relay socket first, then
  removes only its own binding (a later association may get the port back).
  Ruleset (`egressfw.Config.RelayUDP`, `RenderRelays`): two sets,
  `relay_own4/6` (addr . port . uid) and `relay_port4/6` (addr . port), and
  four rules at the head of `output`, for every uid (policed or not, root
  included): `ip daddr . udp dport . meta skuid @relay_own4 accept`, then
  `ip daddr . udp dport @relay_port4 counter drop` (and IPv6). Two sets,
  not one map: nft cannot compare a packet field with a map lookup's value
  (verified, nft 1.1.7), and per-port rules would churn the chain and the
  watchdog's rule counts; every change rewrites both sets in full in one
  transaction, so neither exists without the other. Removed with the uid
  (in the same transaction as its chain: release, or a narrowing update
  that closes it); every full render (start-up, reconciliation, watchdog)
  writes the live bindings; the watchdog counts their elements. A failed
  removal stays in the kernel (owner only, socket closed) until the
  reconciliation it triggers. Audit: explicit exception, like the CDP and
  datagram owner checks: the drop is literal, not `Config.Audit`'s verdict,
  so the binding enforces whenever the table is installed (audit and on).
  This also lets SOCKS5 UDP work under `on` (the owner's datagrams are
  accepted before the policed chain). The `udp_diag` per-datagram check
  stays (defence in depth; P3d enumerates the candidate sockets).
- Sets (5.5, D3). From the scope's active pins, always the full list (never
  a delta): `pinned_ips` on port 0 = whole host, port p = TCP and UDP p, a CIDR
  pin an interval. Left out: name-only pins, every pin while the global egress
  proxy is set (it chooses the address, and a direct connection would bypass
  it; the local recording proxy, forced under isolation, does not make an
  approval name-only: it dials the admitted address, D5. Until the P4c matrix
  it did, so every approval under isolation was name-only and no approved
  address reached the sets: `Manager.approvalsNameOnly`), addresses an asset block rule matches (the pin's name, the address's
  spelling, or any address of its range: `db.MatchAssetInterceptRulesPrefix`
  compares a cidr rule by overlap, an exact_ip rule by containment, a
  fuzzy_ip rule over the addresses of a range of at most 256, failing closed
  above; a hit takes the whole entry out, no range subtraction; review of
  #30), and addresses overlapping the deny set (one bad pin cannot refuse the whole
  render); each is logged. Nothing is resolved again. Deny besides the
  built-ins: the container's own addresses and their networks (the Docker
  subnet) and the database host. A scope whose target gate is off still gets
  pins only: direct destinations are never wider than its approvals (D4:
  unlisted direct traffic rejected).
- Updates. Hooks where the P2c triggers fire, each before the registry close
  (5.7.1 ordering): pin approved (pin observer), pin revoked, task or
  conversation rule changed or gate turned on (`recheckScopeFlows`), global
  block rule changed (`recheckAllFlows`), global egress proxy changed. One
  transaction per uid, only when its list changed; a removed or disabled
  block rule (widening) waits for the periodic reconciliation (full render
  every 5 min).
- Generation and watchdog. Every transaction also writes a `generation` set
  (type mark, read by no rule). Every 10 s (and right after a failed
  transaction) the watchdog reads `nft -j list table` (`egressfw.Inspect`)
  and compares it with what was applied (`Expect`/`Diff`: generation, output
  hook, rule count per chain, element count per set, dispatch entries). Any
  difference logs an ALERT and renders the table again from the database.
- Fail closed (5.10). `on` only; `audit` logs and refuses nothing. Start-up
  render fails: every agent process start is refused (the spawn check in
  `TaskIdentity` and for the untasked executor) until a render succeeds.
  Install fails: the scope's admission fails. Widening update fails: the old,
  stricter set stays, the reconciliation retries. Narrowing update fails: the
  uid's chain is removed (closed); if that fails too, the uid fails closed:
  its proxied flows are revoked, its processes reaped, and no process of it
  may start until a reconciliation succeeds. Watchdog re-render fails: every
  policed uid fails closed the same way. This is a transient operational
  quarantine, not a task lifecycle change (owner decision, review of #32):
  the task's state in the database is unchanged, every spawn is refused, and
  a successful reconciliation lets it run again. A dedicated event or state
  is recorded only if persistence is ever needed.
- Capabilities (5.9). `cap_add: [NET_ADMIN]` on the artex service
  (`docker-compose.yml`, `docker-compose.ghcr.yml`), `nftables` in the image.
  Agents never hold it: setuid to a non-zero uid under no-new-privileges, and
  the shim drops NET_ADMIN, NET_RAW and SYS_ADMIN from the bounding set; the
  netns test checks both a plain task uid and a process started through the
  real drop shim (CapBnd without them, `nft` refused with EPERM, table
  unchanged).
- Seams. P3b: done, see "P3b status" (in `on` every port-53 packet goes to
  the DNS stub; `audit` and `ARTEX_TASK_DNS=resolvers` keep the
  `/etc/resolv.conf` resolvers on port 53, matched before NAT). P3c:
  `firewallOptions.Teardown` gets the removed destinations after every
  narrowing update and release (conntrack by mark, `SOCK_DESTROY`); unset, a
  revoked direct flow is rejected from its next outgoing packet. Done in P3c
  (see "P3c status"): the `ct mark` rule and the teardown.
- Tests: `egressfw/state_test.go` (generation, `CheckAllow`, listing parse,
  every kind of drift); `server/egressfirewall_test.go` (pin feed, install,
  refresh only on change, approval/revocation, teardown seam, each failure
  path, audit, watchdog re-apply and fail closed, local refresh, hooks);
  `server/egressfirewall_wiring_test.go` (database: allocation installs the
  chain, release removes it, the network step quarantines after the reap,
  the retry completes, `on` refuses a scope whose chain cannot be installed,
  pins approved and revoked reach the sets); netns
  (`ARTEX_NETNS_TEST=1 ... -test.run '^TestFirewallNetns$'`): a task uid reaches
  its pinned IP and the proxy (attributed), not an unpinned IP, another
  loopback port or the CDP port until it is listed; another task and 10001
  reach only the proxy; pin added and revoked; a kept destination sees no gap
  across 40 updates; the release closes the uid; a table deleted or an output
  chain flushed from outside is detected and rendered again; a re-render that
  fails fails every policed uid closed and refuses spawns until restored;
  audit logs and counts but accepts; a task uid (plain and through the shim)
  cannot alter the table.
- Relay binding tests: `egressfw/ruleset_test.go` (`RenderRelays`, the
  sets in the full render and `Expect`, invalid relays refused, the drop
  literal in audit); `server/egressfirewall_relay_test.go` (one transaction
  per open and close, full list, kept by reconcile, a stale release leaves
  a reused port alone, removed with the uid, install failure refused in
  audit and on, failed removal reconciled); `traffic/relayguard_test.go`
  (bound before the reply to the replied port, released once after the
  relay socket closed, install failure / unknown owner / attribution off
  refuse the association); netns
  (`ARTEX_NETNS_TEST=1 ... -test.run '^TestRelayOwnerNetns$'`, in `on` and
  `audit`): the owner's datagrams reach the relay; send-then-close: another
  uid binds the owner's source port with `SO_REUSEADDR` (owner's socket
  too), sends and closes at once, three times: the send fails with EPERM,
  the relay receives nothing, the drop counter rises by 3, the owner still
  passes; another task, 10001 and root from their own ports are dropped;
  relay sets flushed from outside are rendered again by the watchdog; close
  empties the sets; with the table gone the binding is refused.

P3c status (implemented; `egressfw/teardown*.go`, `egressfw/ruleset.go`,
`egressfw/state.go`, `server/egressfirewall*.go`). Direct flows (the agent's
own sockets) to a revoked destination are ended, not only rejected from the
next packet; at start-up every direct flow the configuration does not keep is
ended before any agent process may start.

- Mark. Each task chain opens with `ct state new ct mark set <uid>`, in
  every mode (a statement, not a verdict): every new flow the uid's chain
  judges carries the uid as conntrack mark, whatever its verdict. (Until the
  P4c matrix this was one rule `ct mark set meta skuid` at the head of
  `output`, which the image's nft 1.0.6 refuses: see "nft 1.0.6
  compatibility" below.) Flows
  that `policed` accepts before the dispatch (local listeners, DNS) stay
  unmarked; no teardown selects them. The watchdog covers it:
  `State.CTMarked` lists the task chains whose listing holds a `mangle` of
  `ct mark` with the chain's uid, `Expect` requires one per task chain,
  `Diff` reports a missing one, and the task chain rule count includes it.
- nft 1.0.6 compatibility (found by the P4c matrix, the first run of the
  ruleset with the nft of the image, Debian bookworm's 1.0.6; the netns tests
  run the host's nft 1.1.x, which accepts both forms). Two rules failed every
  transaction in the image, so the firewall never installed and every uid
  failed closed, in `audit` as in `on`: `ct mark set meta skuid` ("datatype
  mismatch: expected packet mark, expression has type user ID"; now a literal
  mark per task chain, above), and the port pin lookups `ip daddr . meta
  l4proto . th dport @tN_port4` (the kernel refuses that interval
  concatenation as nft 1.0.6 encodes it: "Operation not supported"; now
  `ip daddr . ip protocol . th dport` and `ip6 daddr . ip6 nexthdr . th
  dport`; an IPv6 packet with an extension header before TCP/UDP matches no
  port entry and is refused). Every render (full, update, both DNS modes,
  audit and on) applies with the image's nft.
- Selection. A revocation (`egressfw.FlowFilter`) ends a flow when a removed
  allow entry covers its destination and none of the uid's current entries
  does (`Keep`): removing a narrower entry under a wider one that stays cuts
  nothing. Covering mirrors the set elements: port 0 is the whole address and
  every protocol (ICMP included), a port is TCP and/or UDP to it. The
  start-up sweep (`egressfw.Sweep`) selects across every uid: a flow of a
  policed uid that its kept list does not cover ("universe minus the kept
  list").
- Sockets first (`DestroySockets`, `SweepSockets`): a sock_diag dump of the
  TCP sockets (every state but LISTEN, TIME_WAIT and NEW_SYN_RECV) and the UDP
  sockets of both families; the selected ones are destroyed with
  `SOCK_DESTROY`, named by the dumped `inet_diag_sockid`, cookie included (a
  socket that reused the tuple is not hit). The agent sees ECONNABORTED. An
  unconnected UDP socket names no peer and is left: each of its datagrams to
  a removed destination is rejected.
- Then conntrack (`FlushConntrack`, `SweepConntrack`; ctnetlink over
  `NETLINK_NETFILTER`, no binary): a dump filtered by mark for a revocation
  (`CTA_MARK`/`CTA_MARK_MASK`, both families; the mark is checked again in
  user space), unfiltered for the sweep; each selected entry deleted by its
  original tuple, id and zone as dumped (a reused tuple with another id is
  refused by the kernel). An entry without a mark predates the ruleset and is
  left (the socket is what matters, and no rule accepts on `ct state`). Both
  steps are idempotent: an entry or a socket gone meanwhile is not an error;
  an interrupted dump (`NLM_F_DUMP_INTR`) is started again, three times,
  then is an error.
- `SOCK_DESTROY` is required in `on` (owner decision, review of #32): the
  ruleset filters output only, so a socket that survives a revocation could
  still read what was received or is in flight. A kernel without it
  (`CONFIG_INET_DIAG_DESTROY`, EOPNOTSUPP: `ErrDestroyUnsupported`) fails the
  teardown like any other error (not retried). Audit only logs.
- Probe (`egressfw.ProbeTeardown`, `firewallOptions.Probe`): after the first
  render that succeeds and before the firewall is healthy, the server does
  the teardown once on itself: a ctnetlink dump filtered by an unused mark,
  and `SOCK_DESTROY` of the client end of a loopback connection of its own,
  which must then read ECONNABORTED. Doing the operation, rather than reading
  the kernel configuration, also covers a missing module (inet_diag,
  tcp_diag, nf_conntrack_netlink), a missing `CAP_NET_ADMIN` and a seccomp or
  LSM refusal. In `on` a failure keeps the firewall unhealthy (no agent
  process starts), fails every uid closed (see "Fail all" below), and is
  tried again by the watchdog's next render; once passed it is not run
  again. In audit it is logged once.
- Start-up sweep (`firewallOptions.Sweep`, owner decision, review of #32): a
  restarted server does not know what the previous process allowed, and
  agent processes can outlive a server crash (5.1: PID 1 relaunches the
  server in the same container). After the probe, before the firewall is
  healthy, every direct flow of a policed uid is ended unless kept: a uid
  with a chain keeps its allow list; every policed uid keeps what the
  ruleset lets it reach anyway, taken from the same configuration the
  ruleset is rendered from (`Config.Reachable`: the local listeners, the DNS
  stub among them at whatever port P3b configures, DNS (the resolvers, or in
  redirect mode port 53 of every address of each family translated to a
  stub: IPv6 only with `Stub6`, since without it the ruleset refuses IPv6
  DNS; second review of #32), the SOCKS5 UDP relays). It runs once; a failure
  (after two retries) is handled like a failed probe. Audit skips it and
  logs.
- Fail all (second review of #32). When every uid fails closed (a failed
  probe or sweep, or a table the watchdog cannot restore), the uids with a
  chain, the untasked executor and every other policed uid that runs a live
  process are failed closed (reaped, spawns refused until a reconciliation):
  a process of a released uid that outlived its release (a server crash)
  would otherwise keep its sockets, and the firewall stops what it sends,
  not what it can still receive. The live uids come from `/proc`
  (`livePolicedUIDs`: real, effective or saved uid, zombies skipped, the
  reap verification's parser). It reads as much as it can: an unreadable or
  malformed status, or a listing cut short, is collected and reported with
  every uid found, which are reaped all the same (third review of #32); a
  process that exited meanwhile is not an error. Any such error, including a
  total failure to list `/proc`, is an ALERT, with spawns still refused.
  Each uid is handled once.
- When the revocation teardown runs. In `on`, after the ruleset change, on
  every narrowing: a narrowing update (keep = the new list), the fallback
  that removes the chain when that update fails, the release (`removeUID`,
  keep = nothing), and a full render that narrows (an earlier failed update,
  a uid no longer active). Audit confines nothing, so it tears nothing down
  and logs the lost destinations.
- Failure (5.10). Retried twice (50 ms, 250 ms); then the uid fails closed
  through the P3a path: its proxied flows revoked, its processes reaped, no
  new process until a reconciliation succeeds. This is a transient
  operational quarantine, not a task lifecycle change: the task's state in
  the database is unchanged (owner decision, review of #32). A failure found
  by a full render is handled once `fw.mu` is released, survives the render
  that found it, and is handled once per uid. On a release the network step
  fails, so the uid is reaped and then quarantined.
- Deviations from 5.7.1. (1) The sockets go before conntrack (5.7.1 names
  conntrack first), so the entry the destroyed socket's reset creates or
  refreshes is deleted too. (2) The teardown runs inside the firewall update,
  right after the set change, so it precedes the proxy registry close that
  the same hook triggers next; the order of 5.7.1 holds for the firewall part
  (DB change, gate caches, the set update, then the teardown), and the two
  closes concern different sockets (the agent's direct ones, the server's
  upstream ones). (3) What 5.10 first called "pause the task" is the operational quarantine
  above, not a paused task.
- Tests: `egressfw/teardown_test.go` (filter, sweep selection, `Reachable`
  in both DNS modes and with and without `Stub6`, ctnetlink and sock_diag
  encoding and decoding,
  selection, ACK/ENOENT, `NLM_F_DUMP_INTR`, malformed replies);
  `egressfw/teardown_netns_linux_test.go` (`TestNetnsTeardown`, kernel,
  namespace root: the probe passes; the revoked entry is deleted and a second
  flush finds none, a kept destination is never flushed; `SOCK_DESTROY` ends
  a live connection and leaves another; the sweep destroys a flow not kept
  and deletes its entry, a kept flow and its entry stay); `egressfw` ruleset
  and state tests (mark rule, watchdog); `server/egressfirewall_test.go`
  (keep after an update and a full render, audit, retries, fail closed,
  release error, unsupported destroy not retried and failing closed, the
  probe gate in `on` and audit with the watchdog's recovery, a watchdog
  failure reaping a live inactive uid once, also when the enumeration fails
  part way, the sweep's order, kept lists,
  failure, recovery, once only, audit); `server/tasklayout_proc_test.go`
  (`livePolicedUIDs` on a fake `/proc`, partial lists with the error);
  netns
  (`ARTEX_NETNS_TEST=1 ... -test.run '^TestTeardownNetns$'`, task uids
  through setpriv): revoking A's pin on a shared address ends A's
  established flow there (ECONNABORTED) and deletes its conntrack entry;
  A's flow to a kept address and B's flow to the same shared address stay up
  with their entries; a new connection of A there is refused; A's release
  ends its last flow. Restart phase: flows that exist when a new server
  process starts (one opened before any table, by a uid whose task was
  released while the server was down; one to an address whose pin was
  revoked meanwhile) are ended by the start-up sweep, with the marked entry
  deleted; a flow to a kept pin, one to a local listener and another uid's
  flow survive with their entries; with a failing probe, then a failing
  sweep, an inactive policed uid's live process is reaped through the real
  reap shim (and so is a leftover helper of a released uid) and no process
  may start; conntrack(8), when installed, checks the entries.

P3b status (implemented; `dnsstub/`, `server/taskdns.go`,
`egressfw/ruleset.go`, `egressfw/state.go`, `egressfw/sockowner*.go`;
revised after the owner review of #33). In `on` the DNS stub of 5.6 runs
and the firewall renders the redirect mode: every port-53 packet of a
policed uid reaches the stub only, within a per-uid kernel rate limit.

- Modes. `on`: `StartTaskFirewall` starts the stub before the first render
  (`startTaskDNS`) on `127.0.0.1:<port>` UDP and TCP, plus `[::1]:<port>`
  when the container has IPv6; `ARTEX_TASK_DNS_PORT` sets the port (default
  15353: not the mDNS port, and no privileged port is relied on, since
  `ip_unprivileged_port_start` varies; the port is held instead, below).
  Upstreams are the resolvers of `/etc/resolv.conf` (Docker's 127.0.0.11),
  tried in order. The firewall renders `dns_redirect` (nat output,
  priority -101, before Docker's own NAT for 127.0.0.11): TCP and UDP port
  53 of a policed uid is translated to the stub whatever resolver the tool
  chose (its own list, Docker's, a pinned host). `ARTEX_TASK_DNS=resolvers`
  keeps the P3a mode. `audit` always renders the resolvers mode and starts
  no stub (owner decision): audit confines nothing, so it must not change
  the effective resolver, refuse queries or rate-limit them.
- IPv6. With the IPv6 stub, IPv6 port 53 is redirected to it; without it,
  IPv6 port 53 is refused in `policed` before the task dispatch, so an
  any-port pin of an IPv6 host is no resolver either.
- Rate limit, kernel first. In redirect mode the first rules of `policed`
  count every packet to the stub (redirected, or sent to it directly)
  against its uid: a dynamic set keyed by `meta skuid`, `update @dns_rate
  { meta skuid limit rate over 500/second burst 1000 packets }`; over the
  cap a packet is rejected before the stub sees it. One uid flooding does
  not starve another. The watchdog expects the set by presence (its
  elements follow the traffic). The stub's own token bucket is the second
  line: per uid when the source socket is attributed, one shared bucket
  for the unattributed (per-address buckets let a send-and-close client
  from varied loopback addresses earn fresh bursts), in a map bounded at
  4096 (least recently used evicted).
- Policy (D2: DNS exfiltration through the resolvers is the accepted
  residual). Forward only: one message to the first upstream that answers,
  over the protocol the query came in on (a truncated UDP answer passes
  through; the client's TCP retry is redirected too). Answers never become
  allow entries (D3); no exemption applies (D7); D6 and D8 concern the
  proxies and are untouched. Refused: AXFR and IXFR (REFUSED: a stream the
  stub does not relay), opcodes other than QUERY (NOTIMP) and messages with
  other than one question (FORMERR, by the server's accept function),
  responses (dropped), a client over its bucket (REFUSED). Upstream
  failure, or no upstream at all: SERVFAIL (no DNS, not broken).
- Attribution (logging and the stub's bucket only, nothing is decided on
  it). A redirected query's client socket is connected to the resolver it
  chose, not to the stub, so `egressfw.SourceOwner` dumps the UDP or TCP
  sockets of the source port (sock_diag) and refuses to guess: no
  candidate or candidates of more than one uid is "unknown"; TCP takes
  client sockets with the exact source address only. Each query is logged
  (uid, qname, qtype, rcode, up to four answers), 20 lines/s with a count
  of the lines left out.
- The port is never free while the server lives (owner decision). The
  server binds the stub's UDP and TCP sockets once, without
  `SO_REUSEADDR` (the guardian, independent of the serving loop), and
  serves `dup(2)` copies of them through a `dnsstub.Stub`. A Stub that
  stops (its listener dies) leaves the port bound, so no task process can
  bind it and receive the other tasks' queries; the supervisor (every 1 s)
  starts a new Stub on new copies. Meanwhile `DNSReady` makes
  `spawnAllowed` refuse every agent process, and queries of the running
  ones queue or time out without reaching a resolver. Socket activation
  or a separate process would be stronger; not needed now.
- Fail closed (5.10). The guardian cannot be bound at start (the port is
  busy; the log names the holder's uid): the redirect is rendered anyway
  (DNS fails), process starts are refused, and binding is retried by the
  supervisor, IPv4 only (the ruleset was rendered without the IPv6 stub,
  so IPv6 port 53 stays refused).
- Watchdog. `dns_redirect` counts as present only on the output hook at
  priority -101 (a chain moved after Docker's NAT would let 127.0.0.11 be
  translated first); its rule count, the `policed` rules (rate limit and
  IPv6 refusal included) and the presence of `dns_rate` are in `Expect`.
- Deferred (owner decision D1 of the review): tools that must reach a
  target's authoritative server directly (`dig @ns.target`, AXFR,
  `version.bind`) get the recursive resolver's answer or a refusal. No
  automatic per-pin exception: P4+ may add an explicit opt-in per scope and
  exact destination, preferably forwarded by the stub, not a NAT exception
  (which would reopen an opaque channel on port 53). A DNS-redirect NAT
  binding is not dropped on revocation (P3c).
- Tests: `dnsstub/stub_test.go` (UDP and TCP forwarding, truncation passed
  through, AXFR/IXFR/UPDATE/two questions refused without reaching the
  upstream, responses unanswered, rate limit per uid, one shared bucket
  for the unattributed, bucket map bounded, upstream down and fallback,
  no upstream, start refusals, busy port, port held against UDP/wildcard/
  TCP binds, held sockets: the port stays bound after a Stub stops and a
  new Stub serves it, a killed listener reported, IPv6 optional, log rate
  limit); `egressfw` (`TestRenderDNSRedirectNoStub6`,
  `TestRenderDNSRateLimit`, `TestParseStateDNSRedirectPriority`,
  `TestParseStateDNSRate`, `TestSourceOwnerDecision`,
  `TestSourceOwnerSelf`); `server/taskdns_test.go` (port setting; audit:
  no stub, resolvers rendered, port untouched; on: redirect and rate limit
  rendered, port held; resolvers mode; restart: the port held while the
  Stub is down, a new Stub answers, released when the server stops; busy
  port: holder named, spawns refused, recovered); netns
  (`ARTEX_NETNS_TEST=1 ... -test.run '^TestDNSStubNetns$'`, through
  `startTaskDNS`): UDP and TCP queries of a task uid, a uid without a chain
  and 10001 to a decoy of their own, Docker's 127.0.0.11, an any-port
  pinned host and the upstream itself are all answered by the upstream
  through the stub and no decoy sees one; IPv6 port 53 goes to the IPv6
  stub (refused without one); the server is not redirected; AXFR and IXFR
  refused and logged with the task's uid; a flood of 3000 datagrams as one
  uid is cut by the kernel limit (2757 dropped, 200 reached the upstream
  at a test cap of 200/s) while another uid still resolves; the serving
  loop killed: a task uid cannot bind the port (UDP or TCP), queries reach
  no resolver, no process may start, then the supervisor restarts the stub
  and queries are answered; audit: no stub, no redirect, the task's own
  resolver answers.

P4a status (implemented; `server/egressfirewall_start.go`,
`server/taskidentity.go`).

- Revert paths leave no kernel state: whenever the firewall is not wanted
  (the flag `off`, or the shared layout in any mode) a table left by an
  earlier per-task start is deleted at start-up (see "P3a status", Install).
- `isolationEnforcementAvailable = true`: an explicit
  `ARTEX_TASK_ISOLATION=on` is accepted. The default stays `off`
  (`execid.ParseMode`; `TestTaskIsolationBuildAllowsOnDefaultOff`), and the
  compose files set no value. Flipping the default is the last P4 step,
  after the real-tools matrix, the `audit` calibration and the rollback
  drill.

P4b status (implemented; `scripts/toolwrap/`, `Dockerfile`,
`skills/bbot-recon/SKILL.md`, CI job `toolproxy`,
[the audit runbook](../task-isolation-audit-runbook.md)). Explicit proxy
for the recon tools (D8) and the audit procedure; the full gated matrix
(tools as task uids through the server in `audit` and `on`) is P4c.

- What the tools do with the proxy variables, verified against the pinned
  versions in a network namespace with loopback only (a direct connection
  fails at once; a lab proxy logs what reaches it): curl, ffuf, httpx and
  sqlmap honour `HTTP(S)_PROXY`; nuclei, katana, subfinder and dalfox ignore
  them and connect directly; bbot's modules ignore them (they follow
  `-c web.http_proxy`). Every tool accepts the proxy URL with the pace
  userinfo in its flag; sqlmap and bbot send no `Proxy-Authorization` (no
  pacing, nothing else lost). The ProjectDiscovery tools also run an update
  check against api.pdtm.sh on every start, through the proxy.
- `artex-toolwrap` (POSIX sh). The image keeps the binaries in
  `/usr/local/lib/artex-tools`; `/usr/local/bin/<tool>` is a symlink to the
  wrapper for nuclei, httpx, katana, subfinder, ffuf, dalfox and bbot. With a
  proxy variable set it adds the tool's own flag (`-proxy`, `-http-proxy`,
  `-x`, `--proxy`, `-c web.http_proxy=`) and `-duc` to the ProjectDiscovery
  tools, unless the command line already names that option; dalfox only in
  scan mode (`scan`, `url`, `file`, `pipe`, `sxss`, found past the global
  options and `--config`'s value), in front of a `--` or at the end; other
  subcommands and a bare target (that form takes no option) are left alone.
  Without a proxy variable it changes nothing.
  sqlmap is not wrapped (it honours the variables). The wrapper is routing,
  not a boundary: under `on` the firewall rejects a direct connection
  whatever the tool does, so the wrapper turns a reject into a gated,
  recorded request.
- DNS: nothing to wrap. Under `on` every port-53 packet of a task goes to
  the stub (P3b), whatever resolver list the tool uses.
- Tests: `scripts/toolwrap/test-toolwrap.sh` (argument handling with fake
  tools: each flag spelling, explicit options kept, dalfox subcommands and
  `--`, arguments with blanks, no proxy variable, unknown name refused; CI
  `shell` job). `scripts/toolwrap/lab/check-tool-proxy.sh`: each real tool,
  called through the wrapper with only the proxy variables, reaches the lab
  target through the proxy and makes no update check (CI job `toolproxy`:
  builds the image's tools stage, runs as root in `unshare -n`; on Dockerfile
  or wrapper changes). This is a proxy-flag compatibility test, not the
  matrix: it builds `--target tools`, not the deployed image, leaves bbot
  out (bbot was checked by hand in the built image) and never goes through
  the server or its gate. The full real-tools matrix of the deployed image,
  in `audit` and `on`, is P4c and is mandatory before `on`.
- Calibration: the runbook covers the demo's `audit` window: start-up
  checks, the log lines and counters to read, four classes for every
  would-be refusal (expected, configuration gap, attribution gap, routing
  gap) and the criteria for `on`. The demo compose gains `NET_ADMIN` and
  passes `ARTEX_TASK_ISOLATION` (default `off`).
- bbot start-up data (owner decision on #36: embedded, not allowed). With a
  fresh, non-root HOME (a task uid) a bbot scan fetched three things before
  it started: the cloudcheck provider list from raw.githubusercontent.com
  (and again whenever the cached file is older than 24 h), the public suffix
  list from publicsuffix.org then raw.githubusercontent.com (tldextract),
  and the Ansible community.general collection from galaxy.ansible.com
  (bbot's dependency installer, keyed on
  `~/.bbot/cache/depsinstaller/setup_status.json`). They are start-up
  dependencies, not task destinations, and raw.githubusercontent.com is far
  too broad to allow. The image bakes them into `/opt/bbot-seed`, pinned:
  the provider list at a fixed cloudcheck commit checked by SHA-256
  (`CLOUDCHECK_DATA_COMMIT`, `CLOUDCHECK_DATA_SHA256`), tldextract's own
  suffix snapshot (its version is pinned by `requirements-bbot.lock`)
  written to its cache under the key bbot's lookup uses with every fetch
  forced to fail, and the installer's flag for the collection (scans run
  `--no-deps`, so the collection itself is never used). `artex-toolwrap`
  copies the seed into the caller's HOME on every bbot run: the provider
  list each time (into `$HOME/.cache`, which cloudcheck always reads, with
  a fresh mtime so the 24 h refresh never fires), the tldextract cache once
  (into `XDG_CACHE_HOME`, set for the agents), the flag when missing.
  `scripts/toolwrap/lab/check-bbot-offline.sh`, run in the final image with
  `--network none` as uid 20001: a passive scan starts with no start-up
  fetch, with the proxy variables set (the lab proxy sees only the scan's
  own module), without them, and with `XDG_CACHE_HOME` set; the same check
  on an image without the seed fails (an Ansible install attempt, 19
  start-up URLs). Local, not in CI: it needs the final image (the bbot
  venv with every module dependency, Playwright, the web build), which CI
  does not build for pull requests; the deploy-demo workflow builds it and
  could run the check before the push.
P4c status (implemented; `scripts/matrix/`, job `matrix` of
`.github/workflows/deploy-demo.yml`). The real-tools matrix of section 7,
run on the deployed image: one part of the gate before `on`. **`on` stays unauthorized until P4d is merged, `TestTeardownNetns` is green, and a deploy of the combined main succeeds. The default stays `off`.**

- How. `scripts/matrix/run_matrix.py` (README beside it) runs the image in
  a compose lab with `ARTEX_TASK_ISOLATION=audit`, then `on`. A conversation
  with the target gate on gets its executor uid from a real first turn; a
  scripted OpenAI-compatible endpoint (`llm/fakellm.py`) answers each cell
  with one `Bash` call, which ARTEX runs as for a model (bash shim, the
  conversation's uid, its BashEnv). Target A is approved through the
  operator API (`POST /api/intercept/pending/{id}/decide`), which pins it
  and feeds the firewall; B and C never are, and the commands name them
  without their literal addresses, so only the network layers can stop
  them. Nothing test-only is in the image.
- Assertions. Every cell declares its path (proxy, direct, proxy-only
  without a lab target, DNS via the stub, DNS via the default resolver),
  and the harness asserts every measurement of that path in each mode: lab
  hits on the target (zero for a refusal in `on`), task-uid packets to the
  local proxy, server packets to the target (the proxy dialling), task-uid
  packets to the target (direct), artex's refusal counters, and the audit
  `would=block` lines for the cell's destination. The packet counts come
  from an observation table the harness installs in the artex container
  (`inet matrix_obs`, before artex's chains); each HTTP cell has its own
  lab port, so the server's one-minute deduplication of audit lines never
  hides a cell's line. No cell is unasserted. The wrapped recon tools
  (nuclei, httpx, katana, ffuf, dalfox, bbot, subfinder) are declared
  `proxy`: one that silently goes direct fails. A self-test cell runs
  nuclei's real binary past `artex-toolwrap`, declared `proxy`: the run
  fails unless the harness flags it.
- Gate. The job `matrix` runs between `image` and `deploy` on the pushed
  image and fails the workflow on any unmet expectation; results are kept
  as an artifact for 30 days. It gates every deploy, whatever mode the
  demo runs. It does not by itself make isolation ready for `on`.
- Found and fixed while building it (each its own PR, merged): #38 (the
  image's nft 1.0.6 refused two rules, so the firewall never installed;
  `ping`/`fping` file capabilities), #39 (every approval under isolation
  was name-only, so no approved address reached the firewall).
- P4d extends this matrix with SSH, SOCKS5, the shared browser through
  MCP and IPv6 (see "P4d status").
- Live-flow revocation stays in the netns tests: `TestTeardownNetns`
  (`ARTEX_NETNS_TEST=1`, see "P3c status") is a gate requirement, run
  locally before `on` (CI cannot run it).

P4d status (implemented; `Dockerfile`, `scripts/matrix/`). The rest of the
gate's coverage, in the same matrix. **`on` stays unauthorized until P4d is merged, `TestTeardownNetns` is green, and a deploy of the combined main succeeds. The default stays `off`.**

- SSH identity. The image carries real passwd and group entries for the
  untasked executor (10001, `artex-exec`) and the default task range
  20000-29999 (`artex-t<uid>`), generated at build time; the build fails if
  a uid of the range already exists. Chosen over nss_wrapper (owner
  decision): every tool's lookups work, with no LD_PRELOAD and no runtime
  file. The uids and the range are fixed (allocation is monotonic, a uid is
  never reused within an epoch, and an entry names no task, so a stale
  entry is harmless). The home field is the HOME the executor sets
  (`/app/data/exec-home`, `/app/data/exec-homes/<uid>`): the OpenSSH client
  reads `~/.ssh` from the passwd home, not from `$HOME`, so the two must
  match. No shell (`/usr/sbin/nologin`), no password. A custom `-data`
  directory or uid range needs matching entries (a derived image).
- Cells added (README "P4d cells"), each asserting its declared path in
  `audit` and `on`:
  - ssh and sshpass against a lab sshd on an approved and an unapproved
    target. The sshpass login must succeed and leave `known_hosts` in the
    passwd home, which is `$HOME`; ssh with keys only must reach the server
    and be refused;
  - SOCKS5 with curl `--socks5-hostname` (CONNECT), and UDP ASSOCIATE with
    a stdlib client, because no tool in the image speaks SOCKS5 UDP. The
    path `socks` asserts the listener traffic, the server dialling the
    target, no direct packet and no use of the HTTP proxy;
  - the seeded browser MCP (playwright-mcp), enabled and shown to the agent
    through the operator API, driving the shared browser over CDP (D10),
    called as a model calls it: A directly, B only as a subresource of a page
    on A, so the call names no B address. The MCP is enabled only before
    these cells, which run last: once it is visible, every turn prepares the
    shared browser for the uid, which then keeps requesting through the proxy
    as that uid in the background;
  - IPv6: an approved (2001:db8:113::10) and an unapproved (::20) target,
    proxied (curl) and direct (curl, nc).
- Harness details found on the way: the SOCKS5 listener is not exempt from
  the agent-side gate, so a command must not write `127.0.0.1:1080` (it
  would wait for an approval); the cells build the address from parts.
  Debian hashes `known_hosts`, so the HOME check uses `ssh-keygen -F`. Lab
  hits are selected by time, because they come from two files.

Before `on` (checklist; `isolationEnforcementAvailable` stayed false until
every item was done, flipped in P4a):

- [x] P2c connection registry and teardown on every trigger of 5.7.1,
  covering pending admissions: the registry entry or a revocable generation
  exists from the gate's decision, so an admission that has not dialled yet
  (a trickled body, pacing, a client waiting out the revocation) cannot dial
  after the revocation. P2c-1 done (registry, pending admissions, scope
  triggers); P2c-2 done (fine-grained triggers, re-check, isolation off,
  keep-alive reuse). Direct-flow teardown (conntrack, `SOCK_DESTROY`) is
  part of the P3 item below.
- [x] SOCKS5 UDP owner check without the `SO_REUSEADDR` ambiguity: enumerate
  every candidate socket bound to the datagram's source address and port
  and fail closed when there is more than one (or when their owners
  differ), with a real test of simultaneous sockets of two uids sharing a
  port (`SO_REUSEADDR`/`SO_REUSEPORT`, as root in a user namespace). Two
  parts, both on main. P3d (#29, intermediate hardening): the
  enumeration refuses simultaneous overlap whenever the candidates are of
  more than one uid (see "P3d status"); it cannot see a second uid that
  shares the port, sends and closes before the lookup. P3a (#30): the
  send-time binding of each relay port to its owner (`meta skuid`), installed
  before the `UDP ASSOCIATE` reply, with the real send-then-close test, closes
  that race (TestRelayOwnerNetns, on and audit).
- [x] P3 firewall (nft ruleset and DNS stub), so a process cannot bypass the
  proxies. P3a (#30: ruleset wired, sets fed by pins, watchdog, fail closed,
  NET_ADMIN, SOCKS5 UDP relay ports bound to their owner), P3b (#33: DNS
  stub, every port-53 packet redirected to it, kernel per-uid rate limit,
  guardian sockets) and P3c (#32: direct-flow teardown with ct mark,
  `SOCK_DESTROY` and conntrack by mark, start-up probe and sweep), all on
  main.
- [x] uid 10001 refused by the proxies in `on` (decided: no allowance).
- [x] SOCKS5 UDP owner check enforced in `audit` too (decided: explicit
  exception, like the CDP owner check).
- [x] Route immutability between the gate's decision and the upstream
  connection (route generations).
- Not blocking: the flaky egress test seen during P2b is non-blocking unless
  it is reproduced.

## 6. Decisions (owner review, PR #13)

| # | Decision | Status |
|---|---|---|
| D1 | uid range 20000-29999 (fits a 16-bit userns map), gid = uid, persisted per scope | **Approved with correction**: no reuse within a container's lifetime; reuse in a later epoch only after the writable-mount sweep (section 5.1). |
| D2 | DNS: redirect every port-53 packet of task uids to an ARTEX stub; DNS exfiltration accepted as residual risk | Approved |
| D3 | Name-only / CDN pins: proxy only; firewall sets hold approved IPs only; no "any subdomain of a scope suffix" | Approved (allow-by-answer for operator-flagged names stays optional, P5) |
| D4 | Unlisted direct TCP: reject in v1; redirect to the transparent listener later | Approved |
| D5 | Vendored go-mitmproxy patch with an upstream `DialContext` hook (`replace` directive), offered upstream | Approved |
| D6 | "Recon sources" list for passive-recon APIs on task traffic | **Approved with conditions**: proxy only, never added to the direct firewall; initially empty; exact host + port entries only, no wildcards or suffixes; every change logged with approver, time and before/after (as `target_gate_exemption_log`, `db/target_pins.go:509`); removal closes admitted flows (5.7.1). |
| D7 | Derived exemptions (LLM gateways, search) not honoured for task-attributed proxy traffic | Approved |
| D8 | With isolation on, agents always get a local ARTEX proxy, also with capture off; only the server uses the global proxy | Approved |
| D9 | One uid per conversation | Approved |
| D10 | One shared browser that switches uid with the scope | Approved |
| D11 | egress-guard kept as an optional outer layer; README updated | Approved |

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
- netns: an established direct TCP flow of a task stops on revocation (next
  outgoing packet rejected, the socket destroyed by `SOCK_DESTROY`, its conntrack
  entry gone by mark); a DNS-redirect NAT binding is dropped; IPv6 DNS; CDP-port
  refresh with `RenderLocal`; watchdog detects a deleted table.
- Connection registry (one test per path, each with a live transfer when the pin
  is revoked, and again for task stop): CONNECT intercepted TLS, CONNECT
  passthrough, plain HTTP with a pooled upstream (and no reuse across scopes),
  SOCKS5 TCP, SOCKS5 UDP association (control and relay both closed), transparent
  flow. Assert the client sees EOF/RST within a bound, the upstream socket is
  closed, and an unrelated scope's flow to the same host stays open. Pin
  superseded with new IPs closes only flows to dropped IPs; removing a recon
  source closes its flows in every scope.
- Lifecycle: reap kills a fork bomb of one uid only and verification finds no
  process; a released uid is never re-allocated in the same epoch (also after
  many allocations); after a simulated new epoch, a uid with a file left in a
  writable mount (`/var/tmp`, the writable layer, the data volume) stays
  `released` and one with none becomes `free`; the release cleanup removes the
  uid's SysV shm/sem/msg and its inodes under the disposable roots only (a
  nested tree of mixed owners loses the uid's inodes only and quarantines), an
  inode of the uid in skills, keys or an operator volume quarantines and stays
  untouched; exhaustion refuses new runs; a narrowed range is refused while an
  active, draining or quarantined uid lies outside it; a second server with
  per-task isolation fails to start.
- Rollback: shared → on migrates; on → off keeps identities and agents still
  read their run dirs; off → on restores enforcement without re-owning;
  `revert-layout` refuses while a task runs, a uid is draining or quarantined, or
  the flag is not off, and afterwards
  `off` behaves exactly like today (existing isolation tests pass).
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
without flags. The proxy behaviour of the recon tools was verified in P4b
(see "P4b status").

| Tool | Egress path | Pinned target | Unpinned target | Notes |
|---|---|---|---|---|
| curl, wget, git, pip, npm, apt | proxy env | via proxy, gated, recorded | 403 + approval request | registries via stored exemptions |
| python requests / urllib, sqlmap | proxy env (sqlmap verified, P4b) | proxy | 403 | |
| Node 24 fetch | proxy env (`NODE_USE_ENV_PROXY=1`) | proxy | 403 | |
| nuclei | ignores env (verified); `artex-toolwrap` adds `-proxy` | proxy (HTTP), direct (network/DNS templates) | 403 / reject | OAST callbacks rejected unless allowed |
| httpx, katana, subfinder | httpx honours env, katana and subfinder ignore it (verified); wrapper adds `-http-proxy` / `-proxy` | proxy or direct | 403 / reject | own resolvers → DNS stub; subfinder sources need D6 |
| ffuf, dalfox | ffuf honours env, dalfox ignores it (verified); wrapper adds `-x` / `--proxy` | proxy | 403 / reject | |
| bbot | modules ignore env (verified); wrapper adds `-c web.http_proxy`; heavy own DNS | proxy + stub | 403 / reject | DNS: stub limit 500/s per task |
| nmap `-sT`/`-sU`/`-Pn`, ncat | direct | allowed (any-port pins; port pins only those ports) | `filtered`/error fast | SYN/raw scans unavailable (no CAP_NET_RAW) |
| hydra, ncrack, ssh, sshpass, ssh-audit | direct | allowed on pinned port | rejected | |
| ping | ICMP datagram socket | allowed (any-port pin) | rejected | |
| shared browser / Playwright MCP | `--proxy-server` | proxy, attributed by uid | 403 | |
| dig/nslookup `@8.8.8.8` | port 53 | redirected to stub | redirected to stub | |
| DoH/DoT to a public resolver | 443/853 direct | rejected unless pinned | rejected | |

## 8. Phased implementation plan

Proxy attribution needs per-task uids (with every task on 10001, `SocketOwner`
cannot tell scopes apart), so identity comes first. Each phase ships behind the
flag; with layout `shared` and flag `off` nothing changes.

| Phase | Content | Effort |
|---|---|---|
| P0 | This document and the `egressfw` prototype | done |
| P1 | (P1c done: release lifecycle draining → stop-and-join → reap → IPC and file cleanup → released, quarantine with reason and retry, writable-mount sweeper, Norma output ownership. P1b done: per-scope identity for Bash, custom tools, stdio MCP, the shared browser and the file tools; per-task layout, idempotent migration, `revert-layout`, reap on release, self-test extension. P1a done: flag, `exec_layout` and transition rules, `exec_identities` allocator with epochs, sweep interface defaulting to "not clean", allocation at task admission/chat/conversation start, `Manager.TaskIdentity` for the spawn sites.) Identity and filesystem foundation: `exec_identities` with epochs and monotonic allocation, identity in ctx for bash/custom tools/MCP/browser/file tools, per-task layout and migration, home/tmp/spill/scripts, umask, archive restore; release: reap + verification, best-effort IPC/shm/tmp cleanup, start-up writable-mount sweep; `exec_layout` state, flag transitions and `revert-layout`; self-test extension; root tests. Slice: `SocketOwner` logging (audit only) to validate attribution early. | 12-15 days |
| P2 | (P2b done: go-mitmproxy dial hook (D5), per-task gate on CONNECT/plain HTTP/SOCKS5 TCP+UDP/transparent with exact-address dials, tunnel retarget refusal, per-connection upstream pools, D7, D8, recon sources (D6) with audit log, SOCKS5 UDP datagram owner check; enforced only in `on`, still refused. P2a done: sock_diag `SocketOwner`, uid→scope from active identities, attribution of the recording proxy, SOCKS5 and transparent listeners, scope columns in the traffic store, audit log with gate dry run, CDP proxy owner check.) Proxy attribution and per-task gating: sock_diag `SocketOwner`, uid→scope registry, MITM addon + go-mitmproxy dial hook (D5), SOCKS5/transparent scope in ctx, CDP proxy owner check, platform 403 codes, D7/D8, recon-sources list (D6) with audit log; per-scope connection registry and teardown on every trigger, tests per path. | 9-11 days |
| P3 | (P3b done: DNS stub in `on` with every port-53 packet of the task uids redirected to it under a per-uid kernel rate limit, guardian sockets and restart, audit unchanged, fail closed. P3a done: `egressfw` wired behind the flag, start-up install before any agent, pin feeder with per-uid atomic updates and reconciliation, own-address/subnet/DB deny, `RenderLocal` for the CDP port, generation watchdog, fail closed, compose `NET_ADMIN`.) Firewall and DNS: `egressfw` wired behind the flag, start-up ordering and fail-closed checks, pin/scope feeder and reconciliation, own-address/DB deny, ct mark + conntrack flush + `SOCK_DESTROY` on revocation, DNS stub, `RenderLocal` for the CDP port, watchdog, compose `NET_ADMIN`, docs. | 7-9 days |
| P4 | (P4b done: `artex-toolwrap` adds the explicit proxy flag to the recon tools that ignore the proxy variables, checked per tool by the proxy-flag compatibility test in CI (`toolproxy`); audit runbook for the demo. P4c, mandatory before `on`: the full matrix of the deployed image through the server in `audit` and `on`.) Rollout: real-tools matrix in the image (CI with a lab target), skill/tool wrapper updates (explicit proxy flags), audit-mode release and calibration, rollback drill (shared→on→off→on, `revert-layout`), flip the default. | 5-6 days |
| P5 (optional) | Redirect unlisted TCP to the transparent listener (D4), allow-by-DNS-answer (D3), google/nftables netlink backend, IPv6 for the transparent listener. | 5-8 days |

Total for P1-P4: roughly 33-41 engineer-days (was 23-32; the difference is tunnel
teardown, uid release/sweep and rollback).
