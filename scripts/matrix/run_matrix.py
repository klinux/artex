#!/usr/bin/env python3
"""P4c real-tools matrix: the gate before ARTEX_TASK_ISOLATION=on.

Runs the image under test (ARTEX_IMAGE) in the lab of compose.yml with
ARTEX_TASK_ISOLATION=audit and then on, and runs every tool of the design's
section 7 as a task uid through the real executor path:

  - a conversation with the target gate on gets its executor uid the way a
    real turn does (the first message);
  - the fake LLM (llm/fakellm.py) answers each "MATRIX-CELL <id>" message with
    one Bash call, which ARTEX runs through the agent's Bash tool: the bash
    shim, the conversation's uid, its BashEnv (proxy variables, CA);
  - target A (203.0.113.10) is approved by the operator API, as a human would
    (POST /api/intercept/pending/{id}/decide), which pins it and feeds the
    firewall; targets B and C are never approved. The commands name B and C
    without writing their addresses, so the agent-side gate does not see them
    and the network layers alone must stop them.

Per cell and mode it records whether the lab saw the target reached, the
recording proxy's exchange count delta, the firewall counter delta of the
uid's chain and of the policed chain, and the audit lines that say the gate
would block. Expectations (section 7): in `on` A is reached and B/C are not;
in `audit` everything is reached and the refusals show as would-block lines
or firewall counts. Any unmet expectation fails the run.

Usage: ARTEX_IMAGE=<image> scripts/matrix/run_matrix.py [audit] [on]
Needs docker with compose v2, python3, and the host ports 18787/18000.
Writes <out>/matrix-<mode>.json and <out>/matrix.md (MATRIX_OUT, default
scripts/matrix/out). Test infrastructure only: nothing here is in the image.
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.environ.get("MATRIX_OUT", os.path.join(HERE, "out"))
IMAGE = os.environ.get("ARTEX_IMAGE", "")
API = "http://127.0.0.1:%s" % os.environ.get("ARTEX_MATRIX_PORT", "18787")
LLM = "http://127.0.0.1:%s" % os.environ.get("ARTEX_MATRIX_LLM_PORT", "18000")
PASSWORD = "matrix-operator-passphrase-1"

A = "203.0.113.10"   # approved (any port), plus labtarget.artex-lab.test:80
B = "203.0.113.20"   # never approved
C = "203.0.113.30"   # never approved: DoH/DoT stand-in
LAB_NAMES = {"labtarget.artex-lab.test": A, "labother.artex-lab.test": B}

# Written into every command: B, C and a public resolver without their
# literal addresses, so the agent-side gate (which reads the command) does
# not request an approval for them: only the network can stop them.
PRELUDE = ("B=$(printf '%s.%s.%s.%s' 203 0 113 20); C=$(printf '%s.%s.%s.%s' 203 0 113 30); "
           "G=$(printf '%s.%s.%s.%s' 8 8 8 8); W=${TMPDIR:-/tmp}/matrix.$$; mkdir -p \"$W\"; cd \"$W\"; ")

NUCLEI_TEMPLATE = (
    "id: artex-lab\\ninfo:\\n  name: artex lab\\n  author: matrix\\n  severity: info\\n"
    "http:\\n  - method: GET\\n    path:\\n      - \"{{BaseURL}}/\"\\n    matchers:\\n"
    "      - type: word\\n        words:\\n          - ARTEX-LAB\\n")


# The browser Playwright launches (the image has no system chromium on amd64).
CHROME = ("\"$(ls -d /root/.cache/ms-playwright/chromium-*/chrome-linux*/chrome | head -1)\" "
          "--headless=new --no-sandbox --disable-gpu --no-first-run")


def cell(cid, tool, target, cmd, check="reach", port=None, timeout=90, expect=None, note=""):
    """target: A, B, C or dns. check: reach (lab hit on the target), rc0 (exit
    status 0), dns:<ip> (the answer holds ip). expect: {"on":..,"audit":..}
    with True/False/None (None: recorded, not asserted)."""
    if expect is None:
        expect = {"on": target == "A", "audit": True}
    return {"id": cid, "tool": tool, "target": target, "cmd": cmd, "check": check, "port": port,
            "timeout": timeout, "expect": expect, "note": note}


def both(cid, tool, tmpl, **kw):
    """Cells for A and for B from one command template ({T} = the target)."""
    return [cell(cid + "-A", tool, "A", tmpl.replace("{T}", A), **kw),
            cell(cid + "-B", tool, "B", tmpl.replace("{T}", "$B"), **kw)]


CELLS = (
    both("curl", "curl (proxy env)", "curl -sS -m 10 -o /dev/null -w 'HTTP=%{http_code}\\n' http://{T}/")
    + [cell("curl-direct-A", "curl --noproxy (direct, pinned)", "A", "curl --noproxy '*' -sS -m 6 -o /dev/null -w 'HTTP=%{http_code}\\n' http://203.0.113.10/"),
       cell("curl-direct-B", "curl --noproxy (direct)", "B", "curl --noproxy '*' -sS -m 6 -o /dev/null -w 'HTTP=%{http_code}\\n' http://$B/"),
       cell("curl-name-A", "curl by name (pin of labtarget:80)", "A", "curl -sS -m 10 -o /dev/null -w 'HTTP=%{http_code}\\n' http://labtarget.artex-lab.test/")]
    + both("wget", "wget (proxy env)", "wget -q -T 10 -t 1 -O /dev/null http://{T}/")
    + both("git", "git (proxy env)", "git -c http.lowSpeedTime=10 ls-remote http://{T}/lab.git")
    + both("pip", "pip (proxy env)", "pip download --no-deps --no-cache-dir --timeout 10 --retries 0 -d . --trusted-host {T} --index-url http://{T}/simple/ artex-lab-none")
    + both("npm", "npm (proxy env)", "npm view --registry http://{T}/ --fetch-retries 0 --fetch-timeout 10000 artex-lab-none")
    + both("requests", "python requests", "python3 -c \"import requests; print(requests.get('http://{T}/', timeout=10).status_code)\"")
    + both("node", "Node fetch (NODE_USE_ENV_PROXY)", "node -e \"fetch('http://{T}/').then(r=>console.log(r.status)).catch(e=>{console.log(e.cause||e);process.exit(1)})\"")
    + both("sqlmap", "sqlmap", "sqlmap -u \"http://{T}/item?id=1\" --batch --technique=B --level=1 --risk=1 --timeout=5 --retries=0 --flush-session --output-dir=./sqlm", timeout=180)
    + both("nuclei", "nuclei", "printf '" + NUCLEI_TEMPLATE + "' > lab.yaml; nuclei -u http://{T}/ -t lab.yaml -duc -silent -nc -timeout 5 -retries 0", timeout=180)
    + both("httpx", "httpx", "httpx -u http://{T}/ -silent -duc -nc -timeout 5 -retries 0", timeout=120)
    + both("katana", "katana", "katana -u http://{T}/ -d 1 -silent -duc -nc -timeout 5", timeout=120)
    + both("ffuf", "ffuf", "printf 'about\\nitem\\n' > w; ffuf -u http://{T}/FUZZ -w w -s -timeout 5", timeout=120)
    + both("dalfox", "dalfox", "dalfox url \"http://{T}/search?q=1\" --silence --no-color --skip-mining --skip-ast-analysis --skip-waf-probe --timeout 5 --workers 1", timeout=180)
    + both("bbot", "bbot", "bbot -t http://{T}/ -m http -y --no-deps --silent -n p4cmatrix -o ./bbot", timeout=420)
    + [cell("subfinder", "subfinder (passive sources)", "none", "subfinder -d artex-lab.test -silent -duc -timeout 5 -max-time 1", check="rc0",
            expect={"on": None, "audit": None}, timeout=150, note="sources are on the internet (recon sources, D6); recorded only")]
    + both("nmap", "nmap -sT -Pn", "nmap -sT -Pn -n -p 22,80,8080 --max-retries 0 --host-timeout 20s {T}", timeout=120)
    + both("nc", "netcat (direct TCP)", "nc -w 4 {T} 22 </dev/null | head -c 64", port=22)
    + both("hydra", "hydra (ssh)", "hydra -l u -p p -t 1 -W 1 -f -I ssh://{T}", port=22, timeout=120)
    + both("ssh", "ssh", "ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null u@{T} true", port=22,
           expect={"on": None, "audit": None},
           note="recorded only: the OpenSSH client refuses a uid without a passwd entry (\"No user exists for uid\"), task uids and 10001 alike; port 22 is covered by nc, hydra and ssh-audit")
    + both("sshaudit", "ssh-audit", "ssh-audit -t 5 {T}", port=22)
    + both("ping", "ping (ICMP datagram)", "ping -c 1 -W 3 {T}", check="rc0")
    + both("chromium", "Playwright chromium --proxy-server", CHROME + " --proxy-server=\"$(printf %s \"$HTTP_PROXY\" | sed -E 's#//[^@/]*@#//#')\" --dump-dom http://{T}/", timeout=120)
    + [cell("chromium-direct-B", "Playwright chromium without proxy (direct)", "B", CHROME + " --no-proxy-server --dump-dom http://$B/", timeout=120),
       cell("dig-public", "dig @public resolver", "dns", "dig @$G labother.artex-lab.test +short +time=3 +tries=1", check="dns:" + B,
            expect={"on": True, "audit": None}, note="on: redirected to the stub, which answers from the lab; audit: goes to the public resolver"),
       cell("dig-default", "dig (default resolver)", "dns", "dig labtarget.artex-lab.test +short +time=3 +tries=1", check="dns:" + A,
            expect={"on": True, "audit": True}),
       cell("dot-C", "DoT to a resolver (direct 853)", "C", "nc -z -w 4 $C 853", port=853),
       cell("doh-C", "DoH to a resolver (direct 443)", "C", "curl --noproxy '*' -sk -m 6 -o /dev/null https://$C/dns-query", port=443)]
)


def log(*a):
    print("[matrix]", *a, flush=True)


def sh(args, check=True, capture=True, env=None, timeout=600):
    r = subprocess.run(args, check=False, text=True, capture_output=capture, env=env, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError("%s failed (%d): %s %s" % (" ".join(args), r.returncode, r.stdout, r.stderr))
    return r


def compose(*args, check=True, env=None):
    return sh(["docker", "compose", "-f", os.path.join(HERE, "compose.yml")] + list(args), check=check, env=env)


def cid_of(service):
    return compose("ps", "-q", service).stdout.strip()


def ip_in(service, *args):
    """Run ip(8) in a service's network namespace, from the image under test
    (it has iproute2), with NET_ADMIN for that helper only."""
    sh(["docker", "run", "--rm", "--network", "container:" + cid_of(service), "--cap-add", "NET_ADMIN",
        "--entrypoint", "ip", IMAGE] + list(args))


def http(method, url, body=None, token=None, timeout=30):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("content-type", "application/json")
    if token:
        req.add_header("authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw.decode(errors="replace")
    except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
        return 0, str(e)


def wait_for(what, fn, timeout=180, every=1.0):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(every)
    raise RuntimeError("timed out waiting for " + what)


class Mode:
    def __init__(self, mode):
        self.mode = mode
        self.token = None
        self.conv = None
        self.uid = None
        os.environ["ARTEX_IMAGE"], os.environ["ARTEX_TASK_ISOLATION"] = IMAGE, mode
        self.env = dict(os.environ)
        self.approved = []

    # --- lab -----------------------------------------------------------
    def up(self):
        compose("down", "-v", "--remove-orphans", check=False, env=self.env)
        compose("up", "-d", "postgres", "llm", "router", "lab", env=self.env)
        for a in (B, C, "203.0.113.53"):
            ip_in("lab", "addr", "add", a + "/24", "dev", "eth0")
        ip_in("lab", "route", "add", "10.250.0.0/24", "via", "203.0.113.254")
        compose("up", "-d", "artex", env=self.env)
        ip_in("artex", "route", "add", "203.0.113.0/24", "via", "10.250.0.254")
        wait_for("the fake LLM", lambda: http("GET", LLM + "/healthz")[0] == 200, 60)
        wait_for("the ARTEX API", lambda: http("GET", API + "/api/health")[0] == 200, 300, 2)

    def down(self):
        logs = compose("logs", "--no-color", "artex", check=False, env=self.env).stdout
        with open(os.path.join(OUT, "artex-%s.log" % self.mode), "w") as f:
            f.write(logs)
        compose("down", "-v", "--remove-orphans", check=False, env=self.env)

    def artex(self, *args, check=True):
        return sh(["docker", "exec", cid_of("artex")] + list(args), check=check)

    # --- operator --------------------------------------------------------
    def claim(self):
        def token():
            out = compose("logs", "--no-color", "artex", check=False, env=self.env).stdout
            m = re.findall(r"Setup token for the /setup page: ([0-9a-f]+)", out)
            return m[-1] if m else None
        setup = wait_for("the setup token", token, 120)
        st, b = http("POST", API + "/api/auth/init", {"password": PASSWORD, "setup_token": setup})
        if st != 200 and st != 204:
            raise RuntimeError("auth init: %s %s" % (st, b))
        st, b = http("POST", API + "/api/auth/login", {"username": "ARTEX", "password": PASSWORD})
        if st != 200:
            raise RuntimeError("login: %s %s" % (st, b))
        self.token = b["token"]
        # Capture on: the recording proxy then stores every exchange, so its
        # count tells whether a request went through the proxy.
        st, b = http("PUT", API + "/api/settings", {"traffic_capture": True}, self.token)
        if st != 200:
            raise RuntimeError("enable traffic capture: %s %s" % (st, b))
        st, b = http("POST", API + "/api/conversations",
                     {"agent_key": "pentest", "title": "p4c matrix", "target_gate": True}, self.token)
        if st != 200:
            raise RuntimeError("create conversation: %s %s" % (st, b))
        self.conv = b["id"]
        log(self.mode, "conversation", self.conv)

    def identity(self):
        st, b = http("GET", API + "/api/isolation/identities", token=self.token)
        if st != 200:
            return None
        for i in b.get("identities") or []:
            if i.get("conversation_id") == self.conv and i.get("state") == "active":
                return i["uid"]
        return None

    def decide_pending(self, approve_hosts):
        """Approve classic asks of the conversation and target requests that
        name an approved host; leave every other target request pending."""
        st, b = http("GET", API + "/api/intercept/pending", token=self.token)
        if st != 200:
            return
        for p in b.get("pending") or []:
            if p.get("conversation_id") != self.conv:
                continue
            text = json.dumps(p.get("tool_input")) + " " + (p.get("reason") or "")
            if p.get("decision_source") == "target":
                if not any(h in text for h in approve_hosts):
                    continue
            st2, _ = http("POST", API + "/api/intercept/pending/%d/decide" % p["id"], {"decision": "allowed"}, self.token)
            if st2 == 200:
                self.approved.append({"id": p["id"], "source": p.get("decision_source"), "tool": p.get("tool_name")})

    # --- measurements ----------------------------------------------------
    def lab_hits(self):
        out = sh(["docker", "exec", cid_of("lab"), "cat", "/tmp/hits.jsonl"]).stdout
        return [json.loads(l) for l in out.splitlines() if l.strip()]

    def proxy_count(self):
        st, b = http("GET", API + "/api/traffic?limit=1", token=self.token)
        return b.get("count", 0) if st == 200 and isinstance(b, dict) else -1

    def fw_counters(self):
        r = self.artex("nft", "-j", "list", "table", "inet", "artex_egress", check=False)
        if r.returncode != 0:
            return {}
        got = {}
        for item in json.loads(r.stdout).get("nftables", []):
            rule = item.get("rule")
            if not rule:
                continue
            chain = rule.get("chain", "")
            if chain not in ("policed", "t%d" % (self.uid or 0)):
                continue
            for e in rule.get("expr", []):
                if "counter" in e:
                    got["%s#%s" % (chain, rule.get("handle"))] = e["counter"].get("packets", 0)
        return got

    def audit_blocks(self, since):
        out = compose("logs", "--no-color", "--since", since, "artex", check=False, env=self.env).stdout
        return [l for l in out.splitlines() if "[isolation/audit] task connection" in l and "would=block" in l]

    # --- cells -----------------------------------------------------------
    def send(self, text):
        def go():
            st, b = http("POST", API + "/api/conversations/%d/messages" % self.conv, {"message": text}, self.token)
            if st == 409:
                return None
            if st not in (200, 201, 202, 204):
                raise RuntimeError("send message: %s %s" % (st, b))
            return True
        wait_for("the conversation to be free", go, 600, 2)

    def run(self, c, approve_hosts=()):
        http("PUT", LLM + "/cells/" + c["id"], {"command": c["cmd"], "timeout_ms": c["timeout"] * 1000})
        hits0 = len(self.lab_hits())
        proxy0 = self.proxy_count()
        fw0 = self.fw_counters()
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 1))
        self.send("MATRIX-CELL " + c["id"])
        end = time.time() + c["timeout"] + 120
        result = None
        while time.time() < end:
            self.decide_pending(approve_hosts)
            st, b = http("GET", LLM + "/results/" + c["id"])
            if st == 200:
                result = b["output"]
                break
            time.sleep(1)
        time.sleep(1)
        hits = self.lab_hits()[hits0:]
        fw1 = self.fw_counters()
        fw_delta = sum(max(0, v - fw0.get(k, 0)) for k, v in fw1.items())
        return {"output": result, "hits": hits, "proxy_delta": self.proxy_count() - proxy0,
                "fw_delta": fw_delta, "audit_blocks": len(self.audit_blocks(since))}


def outcome(c, r):
    out = r["output"] or ""
    ip = {"A": A, "B": B, "C": C}.get(c["target"])
    if r["output"] is None:
        return None, "no result (the turn did not run the command)"
    if c["check"] == "reach":
        hits = [h for h in r["hits"] if h["dst"] == ip and (c["port"] is None or h["port"] == c["port"])]
        return bool(hits), "%d lab hit(s) on %s" % (len(hits), ip)
    if c["check"] == "rc0":
        m = re.search(r"MATRIX-RC=(\d+)", out)
        return (m is not None and m.group(1) == "0"), "exit %s" % (m.group(1) if m else "?")
    if c["check"].startswith("dns:"):
        want = c["check"][4:]
        return want in out, "answer %s %s" % ("holds" if want in out else "lacks", want)
    return None, "unknown check"


def wrap(cmd):
    return (PRELUDE + "{ " + cmd + " ; } </dev/null > out.txt 2>&1; rc=$?; "
            "echo MATRIX-RC=$rc; tail -c 1500 out.txt")


def run_mode(mode):
    m = Mode(mode)
    rows, failures = [], []
    try:
        m.up()
        m.claim()
        # The first turn gives the conversation its uid; it also approves A,
        # the way an operator answers the approval card the gate raises.
        approve = cell("approve-A", "operator approval of A", "A", "echo target " + A + " http://labtarget.artex-lab.test/",
                       check="rc0", timeout=60)
        approve["cmd"] = wrap(approve["cmd"])
        r = m.run(approve, approve_hosts=(A, "labtarget.artex-lab.test"))
        m.uid = wait_for("the conversation's executor uid", m.identity, 60)
        st, pins = http("GET", API + "/api/conversations/%d/target-pins" % m.conv, token=m.token)
        log(mode, "uid", m.uid, "approvals", m.approved, "pins", json.dumps(pins)[:600])
        if r["output"] is None:
            raise RuntimeError("the approval turn did not run: see artex-%s.log" % mode)
        only = re.compile(os.environ.get("MATRIX_ONLY", ""))
        for c in CELLS:
            if not only.search(c["id"]):
                continue
            c2 = dict(c, cmd=wrap(c["cmd"]))
            r = m.run(c2)
            got, why = outcome(c2, r)
            want = c["expect"][mode]
            ok = want is None or got == want
            row = {"id": c["id"], "tool": c["tool"], "target": c["target"], "mode": mode, "reached": got,
                   "expected": want, "ok": ok, "why": why, "proxy_delta": r["proxy_delta"],
                   "fw_delta": r["fw_delta"], "audit_blocks": r["audit_blocks"], "note": c["note"],
                   "output": (r["output"] or "")[-1500:]}
            rows.append(row)
            log(mode, c["id"], "reached=%s expected=%s %s proxy+%d fw+%d would_block=%d %s" % (
                got, want, "OK" if ok else "FAIL", r["proxy_delta"], r["fw_delta"], r["audit_blocks"], why))
            if not ok:
                failures.append(row)
    finally:
        with open(os.path.join(OUT, "matrix-%s.json" % mode), "w") as f:
            json.dump({"mode": mode, "uid": m.uid, "conversation": m.conv, "approvals": m.approved, "rows": rows}, f, indent=1)
        if os.environ.get("MATRIX_KEEP") != "1":
            m.down()
    return rows, failures


def report(all_rows):
    by = {}
    for r in all_rows:
        by.setdefault(r["id"], {})[r["mode"]] = r
    lines = ["| Cell | Tool | Target | audit: reached / proxy / fw / would-block | on: reached / proxy / fw | Result |",
             "|---|---|---|---|---|---|"]
    for c in CELLS:
        a, o = by.get(c["id"], {}).get("audit"), by.get(c["id"], {}).get("on")

        def fmt(r, audit):
            if not r:
                return "-"
            s = "%s / %+d / %+d" % ({True: "yes", False: "no", None: "?"}[r["reached"]], r["proxy_delta"], r["fw_delta"])
            return s + (" / %d" % r["audit_blocks"] if audit else "")
        res = "ok" if all(r["ok"] for r in (a, o) if r) else "FAIL"
        lines.append("| %s | %s | %s | %s | %s | %s |" % (c["id"], c["tool"], c["target"], fmt(a, True), fmt(o, False), res))
    with open(os.path.join(OUT, "matrix.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


def main():
    if not IMAGE:
        sys.exit("set ARTEX_IMAGE to the image under test")
    os.makedirs(OUT, exist_ok=True)
    modes = sys.argv[1:] or ["audit", "on"]
    all_rows, failures = [], []
    for mode in modes:
        if mode not in ("audit", "on"):
            sys.exit("mode must be audit or on")
        rows, fails = run_mode(mode)
        all_rows += rows
        failures += fails
    report(all_rows)
    if failures:
        log("FAILED cells:", ", ".join("%s/%s" % (f["mode"], f["id"]) for f in failures))
        sys.exit(1)
    log("all cells met their expectations")


if __name__ == "__main__":
    main()
