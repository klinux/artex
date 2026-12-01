#!/usr/bin/env python3
"""Scripted OpenAI-compatible endpoint for the P4c real-tools matrix.

The matrix drives the real executor path without a real model: the harness
registers a shell command per cell (PUT /cells/<id>), posts a chat message
"MATRIX-CELL <id>" to an ARTEX conversation, and this endpoint answers the
chat agent's completion request with one Bash tool call carrying that
command (or, for a cell that names a tool, one call of that tool: the
browser MCP). ARTEX runs it through the agent's Bash tool (the bash shim, the
conversation's executor uid, its BashEnv with the proxy settings), exactly as
for a model's call. The next completion request carries the tool result; it
is stored (GET /results/<id>) and the turn ends with a plain answer.

Requests without the Bash tool (titles, summaries, anything else) get a short
text answer. Test infrastructure only: it runs in the matrix lab, never in the
image.
"""

import json
import re
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CELLS = {}
RESULTS = {}
LOCK = threading.Lock()
MARK = re.compile(r"MATRIX-CELL ([A-Za-z0-9_.-]+)")


def text_of(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for p in content:
            if isinstance(p, dict):
                parts.append(str(p.get("text") or p.get("content") or ""))
            else:
                parts.append(str(p))
        return "\n".join(parts)
    return "" if content is None else str(content)


def cell_of(messages):
    for m in reversed(messages):
        if m.get("role") != "user":
            continue
        found = MARK.search(text_of(m.get("content")))
        if found:
            return found.group(1)
    return None


def tool_names(body):
    return {(t.get("function") or {}).get("name") for t in body.get("tools") or []}


def has_bash(body):
    return "Bash" in tool_names(body)


def call_for(cell, names):
    """The tool call for a cell: Bash with its command, or the named tool
    (an MCP tool) with its input, through ExecuteExtraTool when the tool is
    deferred (not in the request's tool list)."""
    if "tool" not in cell:
        return "Bash", {"command": cell["command"], "timeout_ms": int(cell.get("timeout_ms", 120000))}
    if cell["tool"] in names or "ExecuteExtraTool" not in names:
        return cell["tool"], cell.get("input") or {}
    return "ExecuteExtraTool", {"tool_name": cell["tool"], "params": cell.get("input") or {}}


def answer(content=None, tool_call=None):
    msg = {"role": "assistant", "content": content}
    finish = "stop"
    if tool_call is not None:
        msg["tool_calls"] = [tool_call]
        finish = "tool_calls"
    return {
        "id": "chatcmpl-" + uuid.uuid4().hex[:12],
        "object": "chat.completion",
        "created": int(time.time()),
        "model": "matrix-fake",
        "choices": [{"index": 0, "message": msg, "finish_reason": finish}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("[fakellm] " + (fmt % args) + "\n")

    def send_json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_sse(self, resp):
        choice = resp["choices"][0]
        msg = choice["message"]
        delta = {"role": "assistant"}
        if msg.get("content"):
            delta["content"] = msg["content"]
        if msg.get("tool_calls"):
            delta["tool_calls"] = [dict(tc, index=0) for tc in msg["tool_calls"]]
        frames = [
            {"id": resp["id"], "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta}]},
            {"id": resp["id"], "object": "chat.completion.chunk",
             "choices": [{"index": 0, "delta": {}, "finish_reason": choice["finish_reason"]}],
             "usage": resp["usage"]},
        ]
        body = "".join("data: " + json.dumps(f) + "\n\n" for f in frames) + "data: [DONE]\n\n"
        data = body.encode()
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    def do_GET(self):
        if self.path.rstrip("/").endswith("/models"):
            return self.send_json(200, {"object": "list", "data": [{"id": "matrix-fake", "object": "model"}]})
        if self.path.startswith("/results/"):
            cid = self.path[len("/results/"):]
            with LOCK:
                r = RESULTS.get(cid)
            return self.send_json(200, r) if r is not None else self.send_json(404, {"error": "no result"})
        if self.path == "/healthz":
            return self.send_json(200, {"ok": True})
        return self.send_json(404, {"error": "not found"})

    def do_PUT(self):
        if self.path.startswith("/cells/"):
            cid = self.path[len("/cells/"):]
            b = self.body()
            with LOCK:
                CELLS[cid] = b
                RESULTS.pop(cid, None)
            return self.send_json(200, {"ok": True})
        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        if not self.path.rstrip("/").endswith("/chat/completions"):
            return self.send_json(404, {"error": "not found"})
        b = self.body()
        stream = bool(b.get("stream"))
        msgs = b.get("messages") or []
        cid = cell_of(msgs) if has_bash(b) else None
        with LOCK:
            cell = CELLS.get(cid) if cid else None
        if cell is None:
            resp = answer(content="ok")
        elif msgs and msgs[-1].get("role") == "tool":
            with LOCK:
                RESULTS[cid] = {"output": text_of(msgs[-1].get("content")), "at": time.time()}
            resp = answer(content="MATRIX-DONE " + cid)
        else:
            name, args = call_for(cell, tool_names(b))
            resp = answer(tool_call={
                "id": "call_" + uuid.uuid4().hex[:12],
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(args)},
            })
        return self.send_sse(resp) if stream else self.send_json(200, resp)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
