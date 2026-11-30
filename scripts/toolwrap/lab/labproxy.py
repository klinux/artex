#!/usr/bin/env python3
"""Lab forward proxy for check-tool-proxy.sh.

It is also the lab target: every absolute-form request is answered locally
with a small page, nothing goes upstream, and CONNECT is refused (the lab
target is plain HTTP). One line per request goes to stdout:
"PROXY <method> <target> <pace|noauth> ua=<user agent>".
"""
import http.server
import socketserver
import sys

BODY = (
    b'<html><body><a href="/page?id=1">x</a>'
    b'<form action="/s"><input name="q"></form>LABOK</body></html>'
)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _log(self):
        auth = "pace" if self.headers.get("Proxy-Authorization") else "noauth"
        ua = self.headers.get("User-Agent", "")[:40]
        sys.stdout.write(f"PROXY {self.command} {self.path} {auth} ua={ua}\n")
        sys.stdout.flush()

    def do_CONNECT(self):
        self._log()
        self.send_response(403)
        self.end_headers()

    def _answer(self):
        self._log()
        if not self.path.startswith("http"):
            self.send_response(400)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(BODY)

    do_GET = do_POST = do_HEAD = do_PUT = do_OPTIONS = _answer


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    Server(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
