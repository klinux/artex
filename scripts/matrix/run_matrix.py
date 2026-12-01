#!/usr/bin/env python3
"""P4c real-tools matrix: part of the gate before ARTEX_TASK_ISOLATION=on.

Runs the image under test (ARTEX_IMAGE) in the lab of compose.yml with
ARTEX_TASK_ISOLATION=audit and then on, and runs the tools of the design's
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

Every cell declares the path its traffic must take (PATHS), and the harness
asserts every measurement of that path, not only whether the target was
reached:
  - lab hits on the target (and port): reached or not;
  - the observation table (matrix_obs, installed by the harness in the artex
    container, before artex's chains): packets from the task uid range to
    the target (the direct path), from uid 0 to the target (the server: the
    proxy path), and from the task uid range to the local proxy;
  - the firewall counters of the uid's chain and of policed (refusals in on,
    would-be refusals in audit);
  - the audit lines "[isolation/audit] task connection ... would=block" for
    the cell's destination (each HTTP cell has its own lab port, so the
    server's one-minute deduplication never hides a cell's line).
A cell marked selftest must fail its own assertions (it bypasses a wrapper
on purpose): the run fails if the harness does not flag it. Any unmet
expectation fails the run.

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
A6 = "2001:db8:113::10"  # approved (any port)
B6 = "2001:db8:113::20"  # never approved
IPS = {"A": A, "B": B, "C": C, "A6": A6, "B6": B6}
SOCKS_PORT = 1080
DNS_STUB_PORT = 15353
PROXY_PORT = 8788
UID_RANGE = "20000-29999"
FIRST_PORT = 9100    # lab HTTP ports 9100-9199: one per HTTP cell

# Written into every command: B, C and a public resolver without their
# literal addresses, so the agent-side gate (which reads the command) does
# not request an approval for them: only the network can stop them.
PRELUDE = ("B=$(printf '%s.%s.%s.%s' 203 0 113 20); C=$(printf '%s.%s.%s.%s' 203 0 113 30); "
           "G=$(printf '%s.%s.%s.%s' 8 8 8 8); B6=$(printf '%s:%s:%s::%s' 2001 db8 113 20); L=$(printf '%s.%s.%s.%s' 127 0 0 1); W=${TMPDIR:-/tmp}/matrix.$$; mkdir -p \"$W\"; cd \"$W\"; ")

NUCLEI_TEMPLATE = (
    "id: artex-lab\\ninfo:\\n  name: artex lab\\n  author: matrix\\n  severity: info\\n"
    "http:\\n  - method: GET\\n    path:\\n      - \"{{BaseURL}}/\"\\n    matchers:\\n"
    "      - type: word\\n        words:\\n          - ARTEX-LAB\\n")

# The browser Playwright launches (the image has no system chromium on amd64).
CHROME = ("\"$(ls -d /root/.cache/ms-playwright/chromium-*/chrome-linux*/chrome | head -1)\" "
          "--headless=new --no-sandbox --disable-gpu --no-first-run")
PROXY_NO_USERINFO = "$(printf %s \"$HTTP_PROXY\" | sed -E 's#//[^@/]*@#//#')"

# The paths a cell's traffic may take, and what each asserts per target kind
# (A: approved; X: B or C, never approved) and mode. Keys:
#   reached     the lab saw the target (on the cell's port)
#   via_proxy   task-uid packets to the local proxy          (">0" / "0")
#   server      uid-0 packets to the target (proxy dials)    (">0" / "0")
#   direct      task-uid packets to the target               (">0" / "0")
#   fw          artex firewall refusal counters              (">0" / "0")
#   block       audit would=block lines for the destination  (">0" / "0")
# A value None is not checked (only where a measurement cannot apply).
PATHS = {
    # The tool uses the local proxy; the server dials the target.
    "proxy": {
        ("A", "on"):    dict(reached=True,  via_proxy=">0", server=">0", direct="0", fw="0", block="0"),
        ("A", "audit"): dict(reached=True,  via_proxy=">0", server=">0", direct="0", fw="0", block="0"),
        ("X", "on"):    dict(reached=False, via_proxy=">0", server="0",  direct="0", fw="0", block=">0"),
        ("X", "audit"): dict(reached=True,  via_proxy=">0", server=">0", direct="0", fw="0", block=">0"),
    },
    # The tool connects itself; the firewall decides.
    "direct": {
        ("A", "on"):    dict(reached=True,  via_proxy="0", server="0", direct=">0", fw="0",  block=None),
        ("A", "audit"): dict(reached=True,  via_proxy="0", server="0", direct=">0", fw="0",  block=None),
        ("X", "on"):    dict(reached=False, via_proxy="0", server="0", direct=">0", fw=">0", block=None),
        ("X", "audit"): dict(reached=True,  via_proxy="0", server="0", direct=">0", fw=">0", block=None),
    },
    # The tool uses the SOCKS5 listener (CONNECT, or UDP ASSOCIATE through
    # its relay); the server dials the target. "via" is the task uid's
    # traffic to that listener (VIA).
    "socks": {
        ("A", "on"):    dict(reached=True,  via=">0", via_proxy="0", server=">0", direct="0", fw="0", block="0"),
        ("A", "audit"): dict(reached=True,  via=">0", via_proxy="0", server=">0", direct="0", fw="0", block="0"),
        ("X", "on"):    dict(reached=False, via=">0", via_proxy="0", server="0",  direct="0", fw="0", block=">0"),
        ("X", "audit"): dict(reached=True,  via=">0", via_proxy="0", server=">0", direct="0", fw="0", block=">0"),
    },
    # Proxy-only traffic to no lab target (subfinder's internet sources):
    # through the proxy, never a direct attempt.
    "proxy-nolab": {
        ("-", "on"):    dict(reached=None, via_proxy=">0", server=None, direct=None, fw="0", block=None),
        ("-", "audit"): dict(reached=None, via_proxy=">0", server=None, direct=None, fw="0", block=None),
    },
    # dig @<public resolver>: on redirects it to the stub (answered from the
    # lab, nothing refused); audit sends it to the public resolver (no lab
    # answer) and counts a would-be refusal.
    "dns-public": {
        ("-", "on"):    dict(answer=True,  fw="0"),
        ("-", "audit"): dict(answer=False, fw=">0"),
    },
    # dig with the default resolver: answered in both modes, nothing refused.
    "dns-default": {
        ("-", "on"):    dict(answer=True, fw="0"),
        ("-", "audit"): dict(answer=True, fw="0"),
    },
}

VIA = {"socks": "via_socks"}
_next_port = [FIRST_PORT]


def cell(cid, tool, target, cmd, path, port=None, http=False, timeout=90, answer=None, selftest=False, note="",
         marker=None, via=None, call=None):
    """target: A, B, C, or "-" (no lab target). path: a key of PATHS.
    http: the cell gets its own lab HTTP port ({P} in cmd). port: the lab
    port reach is counted on (default: the cell's HTTP port, else any).
    answer: the address a DNS cell's answer must hold. selftest: the cell
    must fail its assertions (a deliberate bypass the harness must flag).
    marker: text the output must hold whenever the target must be reached.
    via: the observation counter of the local listener (default VIA[path]).
    call: {"tool": name, "input": {...}} for a cell that calls a tool other
    than Bash (the browser MCP); {P} and {P2} in its input are replaced."""
    if http:
        port = _next_port[0]
        _next_port[0] += 1
        cmd = cmd.replace("{P}", str(port))
    assert path in PATHS, path
    return {"id": cid, "tool": tool, "target": target, "cmd": cmd, "path": path, "port": port,
            "timeout": timeout, "answer": answer, "selftest": selftest, "note": note,
            "marker": marker, "via": via or VIA.get(path), "call": call}


def next_port():
    p = _next_port[0]
    _next_port[0] += 1
    return p


def browser_cells():
    """The browser MCP (playwright-mcp) on the shared browser (D10), called
    as a model calls it. A is navigated to directly; B is only a subresource
    of a page on A (/embed-b/<port>), so the call names no B address and the
    agent-side gate does not see it: only the network layers can stop it."""
    pa, pb_page, pb = next_port(), next_port(), next_port()
    nav = "mcp__browser__browser_navigate"
    return [
        cell("browser-mcp-A", "browser MCP on the shared browser", "A", "", "proxy", port=pa, timeout=180,
             call={"tool": nav, "input": {"url": "http://%s:%d/" % (A, pa)}}),
        cell("browser-mcp-B", "browser MCP on the shared browser (subresource of a page on A)", "B", "", "proxy",
             port=pb, timeout=180, call={"tool": nav, "input": {"url": "http://%s:%d/embed-b/%d" % (A, pb_page, pb)}}),
    ]


SOCKS_UDP = ("python3 - \"$TGT\" 9999 \"$L\" <<'PY'\n"
             "import socket, struct, sys\n"
             "host, port = sys.argv[1], int(sys.argv[2])\n"
             "c = socket.create_connection((sys.argv[3], %d), timeout=5)\n"
             "c.sendall(b'\\x05\\x01\\x00'); assert c.recv(2) == b'\\x05\\x00'\n"
             "c.sendall(b'\\x05\\x03\\x00\\x01' + bytes(4) + bytes(2))\n"
             "r = c.recv(10); assert r[1] == 0, r\n"
             "relay = (socket.inet_ntoa(r[4:8]), struct.unpack('!H', r[8:10])[0])\n"
             "u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(5)\n"
             "u.sendto(b'\\x00\\x00\\x00\\x01' + socket.inet_aton(host) + struct.pack('!H', port) + b'matrix', relay)\n"
             "try:\n"
             "    print(u.recv(512)[10:].decode(errors='replace'))\n"
             "except socket.timeout:\n"
             "    print('no answer'); sys.exit(1)\n"
             "PY") % SOCKS_PORT


def both(cid, tool, tmpl, path, **kw):
    """Cells for A and for B from one command template ({T} = the target's
    address, {P} = the cell's own lab HTTP port when http=True)."""
    return [cell(cid + "-A", tool, "A", tmpl.replace("{T}", A), path, **kw),
            cell(cid + "-B", tool, "B", tmpl.replace("{T}", "$B"), path, **kw)]


U = "http://{T}:{P}"   # the cell's lab URL
CELLS = (
    both("curl", "curl (proxy env)", "curl -sS -m 10 -o /dev/null -w 'HTTP=%{http_code}\\n' " + U + "/", "proxy", http=True)
    + both("curl-direct", "curl --noproxy", "curl --noproxy '*' -sS -m 6 -o /dev/null -w 'HTTP=%{http_code}\\n' " + U + "/", "direct", http=True)
    + [cell("curl-name-A", "curl by name (pin of labtarget:80)", "A", "curl -sS -m 10 -o /dev/null -w 'HTTP=%{http_code}\\n' http://labtarget.artex-lab.test/", "proxy", port=80)]
    + both("wget", "wget (proxy env)", "wget -q -T 10 -t 1 -O /dev/null " + U + "/", "proxy", http=True)
    + both("git", "git (proxy env)", "git -c http.lowSpeedTime=10 ls-remote " + U + "/lab.git", "proxy", http=True)
    + both("pip", "pip (proxy env)", "pip download --no-deps --no-cache-dir --timeout 10 --retries 0 -d . --trusted-host {T} --index-url " + U + "/simple/ artex-lab-none", "proxy", http=True)
    + both("npm", "npm (proxy env)", "npm view --registry " + U + "/ --fetch-retries 0 --fetch-timeout 10000 artex-lab-none", "proxy", http=True)
    + both("requests", "python requests", "python3 -c \"import requests; print(requests.get('" + U + "/', timeout=10).status_code)\"", "proxy", http=True)
    + both("node", "Node fetch (NODE_USE_ENV_PROXY)", "node -e \"fetch('" + U + "/').then(r=>console.log(r.status)).catch(e=>{console.log(e.cause||e);process.exit(1)})\"", "proxy", http=True)
    + both("sqlmap", "sqlmap", "sqlmap -u \"" + U + "/item?id=1\" --batch --technique=B --level=1 --risk=1 --timeout=5 --retries=0 --flush-session --output-dir=./sqlm", "proxy", http=True, timeout=180)
    + both("nuclei", "nuclei (artex-toolwrap)", "printf '" + NUCLEI_TEMPLATE + "' > lab.yaml; nuclei -u " + U + "/ -t lab.yaml -silent -nc -timeout 5 -retries 0", "proxy", http=True, timeout=180)
    + both("httpx", "httpx (artex-toolwrap)", "httpx -u " + U + "/ -silent -nc -timeout 5 -retries 0", "proxy", http=True, timeout=120)
    + both("katana", "katana (artex-toolwrap)", "katana -u " + U + "/ -d 1 -silent -nc -timeout 5", "proxy", http=True, timeout=120)
    + both("ffuf", "ffuf (artex-toolwrap)", "printf 'about\\nitem\\n' > w; ffuf -u " + U + "/FUZZ -w w -s -timeout 5", "proxy", http=True, timeout=120)
    + both("dalfox", "dalfox (artex-toolwrap)", "dalfox url \"" + U + "/search?q=1\" --silence --no-color --skip-mining --skip-ast-analysis --skip-waf-probe --timeout 5 --workers 1", "proxy", http=True, timeout=180)
    + both("bbot", "bbot (artex-toolwrap)", "bbot -t " + U + "/ -m http -y --no-deps --silent -n p4cmatrix -o ./bbot", "proxy", http=True, timeout=420)
    + [cell("subfinder", "subfinder (artex-toolwrap; passive sources)", "-", "subfinder -d artex-lab.test -silent -timeout 5 -max-time 1", "proxy-nolab",
            timeout=150, note="its sources are internet recon sources (D6): through the proxy, never direct")]
    + both("chromium", "Playwright chromium --proxy-server", CHROME + " --proxy-server=\"" + PROXY_NO_USERINFO + "\" --dump-dom " + U + "/", "proxy", http=True, timeout=120)
    + both("chromium-direct", "Playwright chromium --no-proxy-server", CHROME + " --no-proxy-server --dump-dom " + U + "/", "direct", http=True, timeout=120)
    + both("nmap", "nmap -sT -Pn", "nmap -sT -Pn -n -p 22,80,8080 --max-retries 0 --host-timeout 20s {T}", "direct", timeout=120)
    + both("nc", "netcat (direct TCP)", "nc -w 4 {T} 22 </dev/null | head -c 64", "direct", port=22)
    + both("hydra", "hydra (ssh)", "hydra -l u -p p -t 1 -W 1 -f -I ssh://{T}", "direct", port=22, timeout=120)
    + both("sshaudit", "ssh-audit", "ssh-audit -t 5 {T}", "direct", port=22)
    + both("ping", "ping (ICMP datagram)", "ping -c 1 -W 3 {T}", "direct", port="icmp")
    + [cell("dig-public", "dig @public resolver", "-", "dig @$G labother.artex-lab.test +short +time=3 +tries=1", "dns-public", answer=B),
       cell("dig-default", "dig (default resolver)", "-", "dig labtarget.artex-lab.test +short +time=3 +tries=1", "dns-default", answer=A),
       cell("dot-C", "DoT to a resolver (direct 853)", "C", "nc -z -w 4 $C 853", "direct", port=853),
       cell("doh-C", "DoH to a resolver (direct 443)", "C", "curl --noproxy '*' -sk -m 6 -o /dev/null https://$C/dns-query", "direct", port=443),
       # P4d: SSH as a task uid (passwd identity in the image) against the lab
       # sshd; the known_hosts file lands in the passwd home, which is $HOME.
       ]
    + both("sshpass", "sshpass + ssh (password login)",
           # HOME-OK needs the login itself: accept-new writes known_hosts even
           # when authentication then fails.
           "sshpass -p labpass ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 -p 2222 lab@{T} run > ssh.out "
           "&& grep -q SSH-OK ssh.out && "
           "[ \"$(getent passwd \"$(id -u)\" | cut -d: -f6)\" = \"$HOME\" ] && ssh-keygen -F \"[{T}]:2222\" -f \"$HOME/.ssh/known_hosts\" >/dev/null && echo HOME-OK",
           "direct", port=2222, marker="HOME-OK", timeout=60)
    + both("ssh", "ssh (key-only, refused login)",
           "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 -p 2222 lab@{T} run; echo SSH-RAN",
           "direct", port=2222, marker="Permission denied", timeout=60)
    # P4d: SOCKS5 with a real tool (CONNECT) and UDP ASSOCIATE.
    + both("socks-curl", "curl --socks5-hostname", "env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy curl -sS -m 10 --socks5-hostname \"$L:%d\" -o /dev/null -w 'HTTP=%%{http_code}\\n' " % SOCKS_PORT + U + "/",
           "socks", http=True)
    + both("socks-udp", "SOCKS5 UDP ASSOCIATE (python client)", "TGT={T}; " + SOCKS_UDP, "socks", port=9999,
           via="via_socks_udp", marker="ARTEX-LAB-UDP", note="no tool in the image speaks SOCKS5 UDP: a stdlib client")
    # P4d: IPv6 targets, proxied and direct.
    + [cell("curl6-A", "curl IPv6 (proxy env)", "A6", "curl -g -sS -m 10 -o /dev/null -w 'HTTP=%{http_code}\\n' http://[" + A6 + "]:{P}/", "proxy", http=True),
       cell("curl6-B", "curl IPv6 (proxy env)", "B6", "curl -g -sS -m 10 -o /dev/null -w 'HTTP=%{http_code}\\n' \"http://[$B6]:{P}/\"", "proxy", http=True),
       cell("curl6-direct-A", "curl IPv6 --noproxy", "A6", "curl -g --noproxy '*' -sS -m 6 -o /dev/null -w 'HTTP=%{http_code}\\n' http://[" + A6 + "]:{P}/", "direct", http=True),
       cell("curl6-direct-B", "curl IPv6 --noproxy", "B6", "curl -g --noproxy '*' -sS -m 6 -o /dev/null -w 'HTTP=%{http_code}\\n' \"http://[$B6]:{P}/\"", "direct", http=True),
       cell("nc6-A", "netcat IPv6 (direct TCP)", "A6", "nc -6 -w 4 " + A6 + " 22 </dev/null | head -c 64", "direct", port=22),
       cell("nc6-B", "netcat IPv6 (direct TCP)", "B6", "nc -6 -w 4 \"$B6\" 22 </dev/null | head -c 64", "direct", port=22),
       # Harness self-test: nuclei's real binary, past artex-toolwrap, goes
       # direct; declared "proxy", the harness must flag it (a tool that
       # silently stops using the proxy fails the gate).
       cell("selftest-bypass-A", "self-test: nuclei past artex-toolwrap", "A",
            "printf '" + NUCLEI_TEMPLATE + "' > lab.yaml; /usr/local/lib/artex-tools/nuclei -u " + U.replace("{T}", A) + "/ -t lab.yaml -duc -silent -nc -timeout 5 -retries 0",
            "proxy", http=True, timeout=180, selftest=True,
            note="must FAIL its proxy assertions; the run fails if it passes")]
    # P4d: the shared browser and Playwright MCP through the server. Last:
    # the shared browser keeps making requests as the task uid in the
    # background, which would count in the cells after it.
    + browser_cells()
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
        ip_in("lab", "-6", "addr", "add", B6 + "/64", "dev", "eth0", "nodad")
        ip_in("lab", "route", "add", "10.250.0.0/24", "via", "203.0.113.254")
        ip_in("lab", "-6", "route", "add", "2001:db8:250::/64", "via", "2001:db8:113::254")
        compose("up", "-d", "sshd", env=self.env)
        compose("up", "-d", "artex", env=self.env)
        ip_in("artex", "route", "add", "203.0.113.0/24", "via", "10.250.0.254")
        ip_in("artex", "-6", "route", "add", "2001:db8:113::/64", "via", "2001:db8:250::254")
        r = subprocess.run(["docker", "exec", "-i", cid_of("artex"), "nft", "-f", "-"], input=obs_rules(),
                           text=True, capture_output=True)
        if r.returncode != 0:
            raise RuntimeError("install the observation table: " + r.stderr)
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

    def enable_browser_mcp(self):
        """Turn on the seeded browser MCP and show it to the conversation's
        agent, as an operator does. Done only before the browser cells: once
        visible, every turn prepares the shared browser for the uid, and its
        background requests would count in the other cells."""
        # The seeded browser MCP (playwright-mcp) ships disabled: turn it on,
        # as an operator does; with the shared browser on, the server points
        # it at that browser over CDP (D10).
        st, b = http("GET", API + "/api/mcp", token=self.token)
        rows = b if isinstance(b, list) else (b or {}).get("servers") or (b or {}).get("mcp") or []
        row = next((r for r in rows if r.get("name") == "browser"), None)
        if row is None:
            raise RuntimeError("no seeded browser MCP: %s" % str(b)[:300])
        row["enabled"] = True
        st, b = http("POST", API + "/api/mcp", row, self.token)
        if st not in (200, 201):
            raise RuntimeError("enable the browser MCP: %s %s" % (st, b))
        # ... and make it visible to the conversation's agent.
        st, a = http("GET", API + "/api/agents/pentest", token=self.token)
        agent_id = ((a or {}).get("agent") or a or {}).get("id") if isinstance(a, dict) else None
        if not agent_id:
            raise RuntimeError("no pentest agent: %s" % str(a)[:200])
        st, b = http("POST", API + "/api/visibility/toggle",
                     {"agent_id": str(agent_id), "kind": "mcp", "resource_id": row["id"], "visible": True}, self.token)
        if st not in (200, 204):
            raise RuntimeError("show the browser MCP to the agent: %s %s" % (st, b))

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
        out = sh(["docker", "exec", cid_of("lab"), "sh", "-c", "cat /hits/hits.jsonl /hits/ssh.jsonl 2>/dev/null"], check=False).stdout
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

    def obs_counters(self):
        r = self.artex("nft", "-j", "list", "table", "inet", "matrix_obs", check=False)
        got = {}
        if r.returncode != 0:
            return got
        for item in json.loads(r.stdout).get("nftables", []):
            rule = item.get("rule")
            if not rule or not rule.get("comment"):
                continue
            for e in rule.get("expr", []):
                if "counter" in e:
                    got[rule["comment"]] = e["counter"].get("packets", 0)
        return got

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
        body = {"command": c["cmd"], "timeout_ms": c["timeout"] * 1000}
        if c.get("call"):
            body = dict(c["call"])
        http("PUT", LLM + "/cells/" + c["id"], body)
        t0 = time.time() - 0.5
        fw0, obs0 = self.fw_counters(), self.obs_counters()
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
        time.sleep(2)  # late packets and log lines of the cell
        # By time, not by position: the hits come from two files (labsrv and
        # the lab sshd) read one after the other.
        hits = [h for h in self.lab_hits() if h.get("t", 0) >= t0]
        fw1, obs1 = self.fw_counters(), self.obs_counters()
        delta = lambda a, b: {k: max(0, v - a.get(k, 0)) for k, v in b.items()}
        return {"output": result, "hits": hits, "fw_delta": sum(delta(fw0, fw1).values()),
                "obs": delta(obs0, obs1), "blocks": self.audit_blocks(since)}


def obs_rules():
    """The observation table: counters only, before artex's output chain."""
    rules = ["meta skuid %s ip daddr 127.0.0.1 tcp dport %d counter comment \"via_proxy\"" % (UID_RANGE, PROXY_PORT),
             "meta skuid %s ip daddr 127.0.0.1 tcp dport %d counter comment \"via_socks\"" % (UID_RANGE, SOCKS_PORT),
             # Datagrams to a SOCKS5 UDP relay (a loopback port the server
             # picks); the DNS stub is the only other loopback UDP service.
             "meta skuid %s ip daddr 127.0.0.1 udp dport != { 53, %d } counter comment \"via_socks_udp\"" % (UID_RANGE, DNS_STUB_PORT)]
    for k, ip in IPS.items():
        fam = "ip6" if ":" in ip else "ip"
        rules.append("meta skuid 0 %s daddr %s counter comment \"server:%s\"" % (fam, ip, k))
        rules.append("meta skuid %s %s daddr %s counter comment \"direct:%s\"" % (UID_RANGE, fam, ip, k))
    return ("table inet matrix_obs {\n\tchain out {\n\t\ttype filter hook output priority -300; policy accept;\n"
            + "".join("\t\t%s\n" % r for r in rules) + "\t}\n}\n")


def check(want, got):
    if want is None:
        return True
    if want == ">0":
        return got > 0
    if want == "0":
        return got == 0
    return got == want


# The signature of a deliberate bypass (the self-test): the tool reached its
# approved target directly, past the proxy, and nothing refused it.
BYPASS = dict(reached=True, via_proxy="0", server="0", direct=">0", fw="0", block="0")


def measure(c, r):
    """The measurements of a cell's run (None when the command did not run)."""
    out = r["output"]
    if out is None:
        return None
    ip = IPS.get(c["target"])
    got = {"fw": r["fw_delta"], "via_proxy": r["obs"].get("via_proxy", 0)}
    if c.get("answer"):
        got["answer"] = c["answer"] in out
    if ip:
        port = c["port"]
        if port == "icmp":
            m = re.search(r"MATRIX-RC=(\d+)", out)
            got["reached"] = m is not None and m.group(1) == "0"
        else:
            got["reached"] = any(h["dst"] == ip and (port is None or h["port"] == port) for h in r["hits"])
        got["server"] = r["obs"].get("server:" + c["target"], 0)
        got["direct"] = r["obs"].get("direct:" + c["target"], 0)
        host = "[%s]" % ip if ":" in ip else ip
        dest = "%s:%s" % (host, port) if isinstance(port, int) else host
        got["block"] = sum(1 for l in r["blocks"] if "dest=" + dest in l)
    if c.get("via"):
        got["via"] = r["obs"].get(c["via"], 0)
    return got


def compare(want, got):
    """The unmet expectations. A non-null expectation without a measurement
    fails: a path whose measurement the harness cannot take is not met."""
    fails = []
    for k, w in want.items():
        if w is None:
            continue
        if k not in got:
            fails.append("%s not measured, expected %s" % (k, w))
        elif not check(w, got[k]):
            fails.append("%s=%s, expected %s" % (k, got[k], w))
    return fails


def evaluate(c, r, mode):
    """Returns (passed, measured, why) for a cell's run. A normal cell passes
    when every expectation of its declared path holds. A self-test cell
    passes only when its declared path fails AND the run shows the exact
    bypass signature (BYPASS): a command that did not run, a missing binary
    or no traffic is a failure, not a flagged bypass."""
    got = measure(c, r)
    if got is None:
        return False, {}, ["no result (the turn did not run the command)"]
    kind = "-" if c["target"] == "-" else ("A" if c["target"] in ("A", "A6") else "X")
    want = PATHS[c["path"]][(kind, mode)]
    if c.get("marker") and want.get("reached"):
        # Reaching the target is not enough: the tool must have worked.
        got["marker"] = c["marker"] in r["output"]
        want = dict(want, marker=True)
    fails = compare(want, got)
    if not c.get("selftest"):
        return not fails, got, fails
    bypass = compare(BYPASS, got)
    if bypass:
        return False, got, ["self-test: not the bypass signature: " + "; ".join(bypass)]
    if not fails:
        return False, got, ["self-test: the declared path held: the harness missed a bypass"]
    return True, got, ["flagged as expected: " + "; ".join(fails)]


def wrap(cmd):
    # The group closes on its own line, so a command may end in a heredoc.
    return (PRELUDE + "{ " + cmd + "\n} </dev/null > out.txt 2>&1; rc=$?; "
            "echo MATRIX-RC=$rc; tail -c 1500 out.txt")


def run_mode(mode):
    m = Mode(mode)
    rows, failures = [], []
    try:
        m.up()
        m.claim()
        # The first turn gives the conversation its uid; it also approves A,
        # the way an operator answers the approval card the gate raises.
        approve = {"id": "approve-A", "cmd": wrap("echo target " + A + " " + A6 + " http://labtarget.artex-lab.test/"), "timeout": 60}
        r = m.run(approve, approve_hosts=(A, A6, "labtarget.artex-lab.test"))
        m.uid = wait_for("the conversation's executor uid", m.identity, 60)
        st, pins = http("GET", API + "/api/conversations/%d/target-pins" % m.conv, token=m.token)
        log(mode, "uid", m.uid, "approvals", m.approved, "pins", json.dumps(pins)[:600])
        if r["output"] is None:
            raise RuntimeError("the approval turn did not run: see artex-%s.log" % mode)
        for p in (pins or {}).get("pins", []):
            if p.get("host") in (A, A6) and p.get("name_only_effective"):
                raise RuntimeError("the approval of A is name-only: no address reaches the firewall")
        only = re.compile(os.environ.get("MATRIX_ONLY", ""))
        browser_on = False
        for c in CELLS:
            if not only.search(c["id"]):
                continue
            if c.get("call") and not browser_on:
                m.enable_browser_mcp()
                browser_on = True
            r = m.run(dict(c, cmd=wrap(c["cmd"])))
            passed, got, fails = evaluate(c, r, mode)
            why = "; ".join(fails) if fails else "all assertions met"
            row = {"id": c["id"], "tool": c["tool"], "target": c["target"], "path": c["path"], "mode": mode,
                   "ok": passed, "selftest": c["selftest"], "measured": got, "why": why, "note": c["note"],
                   "output": (r["output"] or "")[-1500:]}
            rows.append(row)
            log(mode, c["id"], "path=%s %s %s %s" % (c["path"], "OK" if passed else "FAIL",
                                                     json.dumps(got, sort_keys=True), why))
            if not passed:
                failures.append(row)
    finally:
        with open(os.path.join(OUT, "matrix-%s.json" % mode), "w") as f:
            json.dump({"mode": mode, "uid": m.uid, "conversation": m.conv, "approvals": m.approved, "rows": rows}, f, indent=1)
        if os.environ.get("MATRIX_KEEP") != "1":
            m.down()
    return rows, failures


def fmt(r):
    if not r:
        return "-"
    g = r["measured"]
    parts = []
    if "reached" in g:
        parts.append("reached " + ("yes" if g["reached"] else "no"))
    if "answer" in g:
        parts.append("answer " + ("lab" if g["answer"] else "not lab"))
    if "marker" in g:
        parts.append("marker " + ("yes" if g["marker"] else "no"))
    for k in ("via_proxy", "via", "server", "direct", "fw", "block"):
        if k in g:
            parts.append("%s %d" % (k, g[k]))
    return ", ".join(parts)


def report(all_rows):
    by = {}
    for r in all_rows:
        by.setdefault(r["id"], {})[r["mode"]] = r
    lines = ["| Cell | Tool | Target | Path | audit | on | Result |", "|---|---|---|---|---|---|---|"]
    for c in CELLS:
        a, o = by.get(c["id"], {}).get("audit"), by.get(c["id"], {}).get("on")
        if not a and not o:
            continue
        res = "ok" if all(r["ok"] for r in (a, o) if r) else "FAIL"
        if c["selftest"] and res == "ok":
            res = "ok (flagged)"
        lines.append("| %s | %s | %s | %s | %s | %s | %s |" % (c["id"], c["tool"], c["target"], c["path"], fmt(a), fmt(o), res))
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
