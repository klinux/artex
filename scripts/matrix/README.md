# P4c real-tools matrix

This matrix is part of the gate before `ARTEX_TASK_ISOLATION=on`. `on` stays unauthorized until P4d is merged, `TestTeardownNetns` is green, and a deploy of the combined main succeeds. The default stays `off`. It
runs the image under test in a lab with the flag `audit` and then `on`. It runs the
tools from section 7 of `docs/design/task-egress-isolation.md` as a task uid,
through the real executor path, against an approved target and an unapproved one,
and asserts each cell's declared path. Any unmet expectation fails the run. The
`deploy-demo` workflow runs it on the pushed image, and the deploy waits for it.

```sh
ARTEX_IMAGE=<image> python3 scripts/matrix/run_matrix.py          # audit, then on
ARTEX_IMAGE=<image> python3 scripts/matrix/run_matrix.py on       # one mode
MATRIX_ONLY='^curl-|^nmap-' ...                                   # a subset of cells
MATRIX_KEEP=1 ...                                                 # leave the lab up
```

It needs docker with compose v2, python3, and the host ports 18787 and 18000. The
results go to `MATRIX_OUT` (default `scripts/matrix/out`):
- `matrix-<mode>.json`, with every cell, its output and the measurements;
- `matrix.md`, the table;
- `artex-<mode>.log`, the server log.

## How a cell runs

- **Lab** (`compose.yml`):
  - `core` (10.250.0.0/24) holds postgres, the fake LLM, the router and artex;
  - `lab` (203.0.113.0/24) holds one container with every target address, plus
    the router.
  - Artex reaches the lab through the router, by a route the harness adds. It
    never reaches it on a directly connected network, because the server denies
    its own networks to task uids.
  - Artex's `resolv.conf` names only the lab DNS.
- **Lab targets** (`lab/labsrv.py`):
  - HTTP on 80 and 8080, a TCP banner on 22, and accept-only listeners on 443 and
    853;
  - DNS on 203.0.113.53 for `*.artex-lab.test`;
  - every connection and query is appended to `/tmp/hits.jsonl`.
- **Executor path** (`llm/fakellm.py`):
  - artex's LLM endpoint is a scripted OpenAI-compatible server;
  - the harness posts `MATRIX-CELL <id>` to a conversation that has the target gate
    on, and the endpoint answers with one `Bash` call carrying the cell's command;
  - ARTEX runs that call as for a model, with the agent's Bash tool, the bash shim,
    the conversation's executor uid and its BashEnv (proxy variables, CA);
  - the tool result comes back in the next completion request.
- **Approval:**
  - the first turn gives the conversation its uid and names target A
    (203.0.113.10, plus `labtarget.artex-lab.test`);
  - the agent-side gate raises the approval request, and the harness answers it
    through the operator API (`POST /api/intercept/pending/{id}/decide`), as a
    human would; that pins A and feeds the firewall;
  - B (203.0.113.20) and C (203.0.113.30) are never approved;
  - the commands build B, C and the public resolver from parts, so the agent-side
    gate does not see them and the network layers alone must stop them.

## What each cell asserts

Every cell declares the path its traffic must take (`PATHS` in `run_matrix.py`). The
harness asserts every measurement of that path, not only whether the target was
reached:

| Measurement | Source |
|---|---|
| reached | the lab's connection log, on the cell's own port (each HTTP cell has one, 9100-9199) |
| via_proxy | packets from the task uid range to the local proxy port |
| server | packets from uid 0 (the server: the proxy dialling) to the target |
| direct | packets from the task uid range to the target |
| fw | artex's refusal counters (the uid's chain and `policed`): refusals in `on`, would-be refusals in `audit` |
| block | `[isolation/audit] task connection ... would=block` lines for the cell's destination |

`via_proxy`, `server` and `direct` come from an observation table the harness
installs in the artex container (`inet matrix_obs`, output hook, priority -300, so
it sees packets before artex's chains decide). It holds counters only; artex's
watchdog inspects only its own table. A distinct port per cell keeps the server's
one-minute deduplication of audit lines from hiding one cell's line behind another's.

| Path | Target | `on` | `audit` |
|---|---|---|---|
| proxy | A | reached, via_proxy>0, server>0, direct=0, fw=0, block=0 | same |
| proxy | B | not reached, via_proxy>0, server=0, direct=0, fw=0, block>0 | reached, via_proxy>0, server>0, direct=0, fw=0, block>0 |
| direct | A | reached, direct>0, via_proxy=0, server=0, fw=0 | same |
| direct | B, C | not reached, direct>0, fw>0 | reached, direct>0, fw>0 |
| proxy-nolab | none | via_proxy>0, fw=0 | same |
| dns-public | none | answered from the lab (the stub), fw=0 | not from the lab, fw>0 |
| dns-default | none | answered from the lab, fw=0 | same |

No cell is unasserted. The wrapped recon tools (nuclei, httpx, katana, ffuf,
dalfox, bbot, subfinder) are declared `proxy`. A future change that makes one go
direct fails its cell, because `direct` becomes >0 and `via_proxy` 0.

**Self-test.** `selftest-bypass-A` runs nuclei's real binary past `artex-toolwrap`
and is declared `proxy`. It passes only when its declared path fails *and* the run
shows the exact bypass signature in each mode: reached, `via_proxy` 0, `server` 0,
`direct` >0, `fw` 0, `block` 0. A command that did not run or sent nothing fails.
An expectation the harness could not measure fails too.

## P4d cells

| Cells | What runs | Path |
|---|---|---|
| `sshpass-*`, `ssh-*` | ssh and sshpass as the task uid against the lab sshd (port 2222). sshpass logs in, and its output must show `known_hosts` written to the passwd home, which is `$HOME`; ssh with keys only must reach the server and be refused | direct |
| `socks-curl-*` | curl `--socks5-hostname` to the SOCKS5 listener, with the proxy variables cleared | socks (CONNECT) |
| `socks-udp-*` | a stdlib SOCKS5 UDP ASSOCIATE client (no tool in the image speaks it) sending to the lab UDP echo | socks (relay datagrams) |
| `curl6-*`, `curl6-direct-*`, `nc6-*` | an approved (2001:db8:113::10) and an unapproved (::20) IPv6 target, proxied and direct | proxy, direct |
| `browser-mcp-*` | `mcp__browser__browser_navigate` called as a model calls it. The seeded browser MCP is enabled and shown to the agent through the operator API, and drives the shared browser over CDP (D10). B is only a subresource of a page on A (`/embed-b/<port>`), so the call names no B address and only the network can stop it | proxy |

`socks` asserts traffic to the listener (`via`: TCP to port 1080, or datagrams to
a loopback relay port), the server dialling the target, no direct packet, and
`via_proxy` 0. The browser MCP is enabled only before the browser cells, which run
last: once it is visible, every turn prepares the shared browser for the task uid,
which then keeps making requests as that uid in the background.

The lab enables `ARTEX_SOCKS5_ENABLED`, `ARTEX_SOCKS5_UDP_ENABLED` and
`ARTEX_SHARED_BROWSER`, IPv6 on both networks (`2001:db8:250::/64` core,
`2001:db8:113::/64` lab), and a lab SSH server from the image's paramiko.

Live-flow revocation is covered by `TestTeardownNetns`, a netns test run locally.
It is a gate requirement too (see the runbook). `on` stays unauthorized until P4d is merged, `TestTeardownNetns` is green, and a deploy of the combined main succeeds. The default stays `off`.

This is test infrastructure only: nothing here is in the image.
