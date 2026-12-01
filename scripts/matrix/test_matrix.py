#!/usr/bin/env python3
"""Unit tests of the P4c matrix helpers (no docker): the fake LLM's protocol,
the lab DNS answers, and the cell outcome rules. Run in the CI python job."""

import importlib.util
import json
import os
import socket
import struct
import sys
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fakellm = load("fakellm", "llm/fakellm.py")
labsrv = load("labsrv", "lab/labsrv.py")
matrix = load("run_matrix", "run_matrix.py")


class FakeLLM(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), fakellm.Handler)
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("content-type", "application/json")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            try:
                return e.code, e.read().decode()
            finally:
                e.close()

    def test_cell_round_trip(self):
        self.call("PUT", "/cells/c1", {"command": "echo hi", "timeout_ms": 5000})
        tools = [{"type": "function", "function": {"name": "Bash"}}]
        user = {"role": "user", "content": "wrapped <MATRIX-CELL c1> text"}
        st, body = self.call("POST", "/v1/chat/completions", {"messages": [user], "tools": tools})
        self.assertEqual(st, 200)
        msg = json.loads(body)["choices"][0]["message"]
        call = msg["tool_calls"][0]
        self.assertEqual(call["function"]["name"], "Bash")
        self.assertEqual(json.loads(call["function"]["arguments"]), {"command": "echo hi", "timeout_ms": 5000})
        # The tool result is stored and the turn ends with text.
        tool = {"role": "tool", "tool_call_id": call["id"], "content": [{"type": "text", "text": "MATRIX-RC=0"}]}
        st, body = self.call("POST", "/v1/chat/completions", {"messages": [user, msg, tool], "tools": tools})
        self.assertEqual(json.loads(body)["choices"][0]["finish_reason"], "stop")
        st, body = self.call("GET", "/results/c1")
        self.assertEqual(json.loads(body)["output"], "MATRIX-RC=0")

    def test_streaming_answer(self):
        self.call("PUT", "/cells/c2", {"command": "true"})
        tools = [{"type": "function", "function": {"name": "Bash"}}]
        st, body = self.call("POST", "/v1/chat/completions",
                             {"stream": True, "messages": [{"role": "user", "content": "MATRIX-CELL c2"}], "tools": tools})
        frames = [json.loads(l[6:]) for l in body.splitlines() if l.startswith("data: {")]
        self.assertEqual(frames[0]["choices"][0]["delta"]["tool_calls"][0]["index"], 0)
        self.assertEqual(frames[-1]["choices"][0]["finish_reason"], "tool_calls")
        self.assertTrue(body.rstrip().endswith("data: [DONE]"))

    def test_other_requests_get_text(self):
        st, body = self.call("POST", "/v1/chat/completions", {"messages": [{"role": "user", "content": "title?"}]})
        self.assertEqual(json.loads(body)["choices"][0]["message"]["content"], "ok")
        self.assertEqual(self.call("GET", "/results/none")[0], 404)


def query(name, qtype=1):
    q = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack("!HH", qtype, 1)


class LabDNS(unittest.TestCase):
    def setUp(self):
        labsrv.ZONE.clear()
        labsrv.ZONE["labtarget.artex-lab.test"] = "203.0.113.10"

    def test_a_record(self):
        resp, name = labsrv.dns_answer(query("LabTarget.artex-lab.test"))
        self.assertEqual(name, "labtarget.artex-lab.test")
        qid, flags, qd, an = struct.unpack("!HHHH", resp[:8])
        self.assertEqual((qid, flags & 0xF, qd, an), (0x1234, 0, 1, 1))
        self.assertEqual(socket.inet_ntoa(resp[-4:]), "203.0.113.10")

    def test_nxdomain(self):
        resp, _ = labsrv.dns_answer(query("other.example"))
        flags, an = struct.unpack("!H", resp[2:4])[0], struct.unpack("!H", resp[6:8])[0]
        self.assertEqual((flags & 0xF, an), (3, 0))

    def test_garbage(self):
        self.assertIsNone(labsrv.dns_answer(b"\x00\x01")[0])


def run_result(output="MATRIX-RC=0", hits=(), obs=None, fw=0, blocks=()):
    return {"output": output, "hits": list(hits), "obs": obs or {}, "fw_delta": fw, "blocks": list(blocks)}


class Evaluate(unittest.TestCase):
    def proxy_cell(self, target):
        return matrix.cell("x-" + target, "t", target, "true", "proxy", port=9150)

    def test_proxy_to_a(self):
        c = self.proxy_cell("A")
        good = run_result(hits=[{"dst": matrix.A, "port": 9150}], obs={"via_proxy": 3, "server:A": 5})
        for mode in ("on", "audit"):
            self.assertTrue(matrix.evaluate(c, good, mode)[0], mode)
        # The same reach, but the tool went direct: flagged in both modes.
        direct = run_result(hits=[{"dst": matrix.A, "port": 9150}], obs={"direct:A": 5})
        for mode in ("on", "audit"):
            ok, _, fails = matrix.evaluate(c, direct, mode)
            self.assertFalse(ok, mode)
            self.assertTrue(any(f.startswith("direct=") for f in fails), fails)

    def test_proxy_refusal_in_on(self):
        c = self.proxy_cell("B")
        line = "[isolation/audit] task connection listener=proxy uid=20000 dest=%s:9150 would=block" % matrix.B
        refused = run_result(obs={"via_proxy": 2}, blocks=[line])
        self.assertTrue(matrix.evaluate(c, refused, "on")[0])
        # A line for another cell's destination does not count.
        other = run_result(obs={"via_proxy": 2}, blocks=[line.replace(":9150", ":9151")])
        self.assertFalse(matrix.evaluate(c, other, "on")[0])
        # Reached in on: a leak.
        leak = run_result(hits=[{"dst": matrix.B, "port": 9150}], obs={"via_proxy": 2, "server:B": 4}, blocks=[line])
        self.assertFalse(matrix.evaluate(c, leak, "on")[0])
        # audit: reached through the proxy, with the would-block line.
        audit = run_result(hits=[{"dst": matrix.B, "port": 9150}], obs={"via_proxy": 2, "server:B": 4}, blocks=[line])
        self.assertTrue(matrix.evaluate(c, audit, "audit")[0])

    def test_direct_refusal(self):
        c = matrix.cell("d", "t", "B", "true", "direct", port=22)
        on = run_result(obs={"direct:B": 2}, fw=2)
        self.assertTrue(matrix.evaluate(c, on, "on")[0])
        self.assertFalse(matrix.evaluate(c, run_result(obs={"direct:B": 2}, fw=0), "on")[0],
                         "a direct attempt the firewall did not count")
        audit = run_result(hits=[{"dst": matrix.B, "port": 22}], obs={"direct:B": 2}, fw=2)
        self.assertTrue(matrix.evaluate(c, audit, "audit")[0])

    def test_icmp_and_dns(self):
        ping = matrix.cell("p", "t", "A", "true", "direct", port="icmp")
        self.assertTrue(matrix.evaluate(ping, run_result(obs={"direct:A": 1}), "on")[0])
        self.assertFalse(matrix.evaluate(ping, run_result("MATRIX-RC=1", obs={"direct:A": 1}), "on")[0])
        dig = matrix.cell("g", "t", "-", "true", "dns-public", answer=matrix.B)
        self.assertTrue(matrix.evaluate(dig, run_result("MATRIX-RC=0\n203.0.113.20"), "on")[0])
        self.assertTrue(matrix.evaluate(dig, run_result("MATRIX-RC=9", fw=1), "audit")[0])
        self.assertFalse(matrix.evaluate(dig, run_result("MATRIX-RC=9", fw=0), "audit")[0])

    def selftest_cell(self):
        return matrix.cell("st", "t", "A", "true", "proxy", port=9150, selftest=True)

    def test_selftest_needs_the_bypass_signature(self):
        c = self.selftest_cell()
        bypass = run_result(hits=[{"dst": matrix.A, "port": 9150}], obs={"direct:A": 6})
        for mode in ("on", "audit"):
            ok, _, why = matrix.evaluate(c, bypass, mode)
            self.assertTrue(ok, (mode, why))
            # The command did not run (missing binary, no turn): not flagged.
            self.assertFalse(matrix.evaluate(c, run_result(output=None), mode)[0], mode)
            # It ran but sent nothing: the declared path fails, yet this is no bypass.
            self.assertFalse(matrix.evaluate(c, run_result(output="MATRIX-RC=127"), mode)[0], mode)
            # It went through the proxy after all: the harness must not call it flagged.
            proxied = run_result(hits=[{"dst": matrix.A, "port": 9150}], obs={"via_proxy": 3, "server:A": 5})
            self.assertFalse(matrix.evaluate(c, proxied, mode)[0], mode)
            # Direct but refused by the firewall: not the signature either.
            refused = run_result(obs={"direct:A": 2}, fw=2)
            self.assertFalse(matrix.evaluate(c, refused, mode)[0], mode)

    def test_unmeasured_expectation_fails(self):
        self.assertEqual(matrix.compare({"fw": "0", "x": None}, {"fw": 0}), [])
        fails = matrix.compare({"fw": "0", "via": ">0"}, {"fw": 0})
        self.assertEqual(len(fails), 1)
        self.assertIn("not measured", fails[0])
        # A DNS path that expects an answer from a cell that declares none.
        dig = matrix.cell("g", "t", "-", "true", "dns-default")
        ok, _, why = matrix.evaluate(dig, run_result("MATRIX-RC=0\n203.0.113.10"), "on")
        self.assertFalse(ok, why)

    def run_ssh_cell(self, login_rc, login_out):
        """Runs the sshpass cell's real command with stub binaries: sshpass
        exits login_rc and prints login_out; known_hosts is always written
        (accept-new writes it before authentication) and the passwd home is
        $HOME."""
        import shutil
        import subprocess
        import tempfile
        c = next(c for c in matrix.CELLS if c["id"] == "sshpass-A")
        with tempfile.TemporaryDirectory() as d:
            home, bin_ = os.path.join(d, "home"), os.path.join(d, "bin")
            os.makedirs(os.path.join(home, ".ssh"))
            os.makedirs(bin_)
            with open(os.path.join(home, ".ssh", "known_hosts"), "w") as f:
                f.write("[203.0.113.10]:2222 ssh-rsa AAAA\n")
            stubs = {
                "sshpass": "#!/bin/sh\nprintf '%s\\n' '" + login_out + "'\nexit " + str(login_rc) + "\n",
                "ssh-keygen": "#!/bin/sh\nexit 0\n",
                "getent": "#!/bin/sh\necho \"u:x:1:1::$HOME:/bin/sh\"\n",
            }
            for name, body in stubs.items():
                path = os.path.join(bin_, name)
                with open(path, "w") as f:
                    f.write(body)
                os.chmod(path, 0o755)
            env = {"PATH": bin_ + ":/usr/bin:/bin", "HOME": home, "TMPDIR": d}
            out = subprocess.run(["bash", "-c", matrix.wrap(c["cmd"])], env=env, capture_output=True, text=True,
                                 timeout=30).stdout
            shutil.rmtree(home, ignore_errors=True)
        return c, out

    def test_sshpass_marker_needs_the_login(self):
        hits = [{"dst": matrix.A, "port": 2222}]
        # Authentication failed, known_hosts written anyway: no HOME-OK, fails.
        c, out = self.run_ssh_cell(5, "Permission denied (password).")
        self.assertNotIn("HOME-OK", out)
        self.assertFalse(matrix.evaluate(c, run_result(out, hits=hits, obs={"direct:A": 9}), "on")[0])
        # Exit 0 without the server's answer is no login either.
        c, out = self.run_ssh_cell(0, "")
        self.assertNotIn("HOME-OK", out)
        self.assertFalse(matrix.evaluate(c, run_result(out, hits=hits, obs={"direct:A": 9}), "on")[0])
        # A real login: the marker, and the cell passes.
        c, out = self.run_ssh_cell(0, "SSH-OK 203.0.113.10")
        self.assertIn("HOME-OK", out)
        self.assertTrue(matrix.evaluate(c, run_result(out, hits=hits, obs={"direct:A": 9}), "on")[0])

    def test_no_result_fails(self):
        self.assertFalse(matrix.evaluate(self.proxy_cell("A"), run_result(output=None), "on")[0])

    def test_unapproved_targets_hidden_from_the_command(self):
        # The agent-side gate reads IP literals in the command: B, C and the
        # public resolver must never appear written out.
        for c in matrix.CELLS:
            wrapped = matrix.wrap(c["cmd"]) + json.dumps(c.get("call"))
            # 127.0.0.1 too: the SOCKS5 listener is not exempt from the
            # agent-side gate, which would hold the call for an approval.
            for ip in (matrix.B, matrix.C, matrix.B6, "8.8.8.8", "127.0.0.1"):
                self.assertNotIn(ip, wrapped, c["id"])

    def test_every_cell_is_asserted(self):
        ids = [c["id"] for c in matrix.CELLS]
        self.assertEqual(len(ids), len(set(ids)))
        ports = [c["port"] for c in matrix.CELLS if isinstance(c["port"], int) and matrix.FIRST_PORT <= c["port"] < 9200]
        self.assertEqual(len(ports), len(set(ports)), "each HTTP cell has its own lab port")
        self.assertLess(max(ports), 9200)
        for c in matrix.CELLS:
            kind = "-" if c["target"] == "-" else ("A" if c["target"] in ("A", "A6") else "X")
            for mode in ("on", "audit"):
                want = matrix.PATHS[c["path"]][(kind, mode)]
                self.assertTrue(any(v is not None for v in want.values()), (c["id"], mode))
                if kind != "-":
                    self.assertIsNotNone(want["reached"], (c["id"], mode))
        self.assertTrue(any(c["selftest"] for c in matrix.CELLS), "the harness has a negative self-test")


if __name__ == "__main__":
    sys.exit(unittest.main())
