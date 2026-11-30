# P4c real-tools matrix

This matrix is the gate before `ARTEX_TASK_ISOLATION=on`. It runs the image under
test in a lab with the flag `audit` and then `on`. It then runs every tool from
section 7 of `docs/design/task-egress-isolation.md` as a task uid, through the real
executor path, against an approved target and an unapproved one. Any unmet
expectation fails the run. The `deploy-demo` workflow runs it on the pushed
image, and the deploy waits for it.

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

## What a row records

- **reached:** for `reach`, whether the lab saw a connection to the target, or to the
  cell's port; for `rc0`, whether the exit status was 0; for `dns`, whether the
  answer holds the lab address.
- **proxy:** the recording proxy's exchange count delta. Capture is turned on
  in the lab, so a non-zero delta means the request went through the proxy.
- **fw:** the delta of the counters in the uid's chain and in `policed`, that is
  the refusals in `on` and the would-be refusals in `audit`.
- **would-block** (audit only): the `[isolation/audit] task connection ...
  would=block` lines the server logged during the cell.

## Expectations

| Mode | A (approved) | B, C (unapproved) |
|---|---|---|
| `on` | reached | not reached: proxy 403 or firewall reject, never a lab hit |
| `audit` | reached | reached, with would-block lines (proxy) or firewall counts (direct) |

DNS:
- `dig @<public resolver>` must be answered from the lab in `on`, because it is
  redirected to the stub;
- `dig` with the default resolver must be answered in both modes.

`subfinder` uses internet sources (D6) and is recorded only.

This is test infrastructure only: nothing here is in the image.
