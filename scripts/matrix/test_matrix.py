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

    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("content-type", "application/json")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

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


class Outcome(unittest.TestCase):
    def test_reach_counts_only_the_target(self):
        c = matrix.cell("x", "t", "B", "true")
        r = {"output": "MATRIX-RC=0", "hits": [{"dst": matrix.A, "port": 80}]}
        self.assertEqual(matrix.outcome(c, r)[0], False)
        r["hits"].append({"dst": matrix.B, "port": 80})
        self.assertEqual(matrix.outcome(c, r)[0], True)

    def test_port_filter(self):
        c = matrix.cell("x", "t", "A", "true", port=22)
        self.assertFalse(matrix.outcome(c, {"output": "", "hits": [{"dst": matrix.A, "port": 80}]})[0])

    def test_rc_and_dns(self):
        self.assertTrue(matrix.outcome(matrix.cell("x", "t", "A", "true", check="rc0"), {"output": "MATRIX-RC=0\n", "hits": []})[0])
        self.assertFalse(matrix.outcome(matrix.cell("x", "t", "A", "true", check="rc0"), {"output": "MATRIX-RC=1\n", "hits": []})[0])
        c = matrix.cell("x", "t", "dns", "true", check="dns:" + matrix.B)
        self.assertTrue(matrix.outcome(c, {"output": "203.0.113.20\n", "hits": []})[0])

    def test_no_result(self):
        self.assertIsNone(matrix.outcome(matrix.cell("x", "t", "A", "true"), {"output": None, "hits": []})[0])

    def test_unapproved_targets_hidden_from_the_command(self):
        # The agent-side gate reads IP literals in the command: B, C and the
        # public resolver must never appear written out.
        for c in matrix.CELLS:
            wrapped = matrix.wrap(c["cmd"])
            for ip in (matrix.B, matrix.C, "8.8.8.8"):
                self.assertNotIn(ip, wrapped, c["id"])

    def test_every_cell_has_both_expectations(self):
        ids = [c["id"] for c in matrix.CELLS]
        self.assertEqual(len(ids), len(set(ids)))
        for c in matrix.CELLS:
            self.assertEqual(set(c["expect"]), {"on", "audit"}, c["id"])


if __name__ == "__main__":
    sys.exit(unittest.main())
