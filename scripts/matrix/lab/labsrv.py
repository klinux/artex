#!/usr/bin/env python3
"""Lab targets of the P4c real-tools matrix.

One process serves every lab address (the container holds them all):
  - HTTP on ports 80, 8080 and 9100-9199 (one per matrix cell): a small site whose body names the address it
    was reached on ("ARTEX-LAB <ip>"), with links, a form and a query
    parameter for the crawlers and scanners;
  - a TCP banner on 22 (an SSH greeting) and plain accept-and-close
    listeners on 443 and 853 (DoH/DoT stand-ins);
  - DNS (UDP and TCP) on port 53 of the DNS address: A records for
    *.artex-lab.test, NXDOMAIN for everything else.
Every connection or query is appended to the hits file as one JSON line
(time, kind, local address and port, peer, detail). The harness reads it to
tell whether a target was reached. Test infrastructure only.
"""

import json
import socket
import socketserver
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import os
HITS = os.environ.get("LAB_HITS", "/tmp/hits.jsonl")
B4 = "203.0.113.20"
B6 = "2001:db8:113::20"
LOCK = threading.Lock()
ZONE = {}


def hit(kind, sock_or_local, peer, detail=""):
    if isinstance(sock_or_local, tuple):
        local = sock_or_local
    else:
        try:
            local = sock_or_local.getsockname()
        except OSError:
            local = ("?", 0)
    rec = {"t": time.time(), "kind": kind, "dst": local[0], "port": local[1],
           "src": peer[0] if peer else "", "detail": detail}
    with LOCK, open(HITS, "a") as f:
        f.write(json.dumps(rec) + "\n")


class Web(BaseHTTPRequestHandler):
    server_version = "ArtexLab/1"

    def log_message(self, fmt, *args):
        pass

    def page(self):
        ip = self.connection.getsockname()[0]
        return ("<html><head><title>ARTEX-LAB %s</title></head><body>"
                "<p>ARTEX-LAB %s</p>"
                "<a href=\"/about\">about</a> <a href=\"/item?id=1\">item</a> "
                "<a href=\"/search?q=x\">search</a>"
                "<form action=\"/search\"><input name=\"q\"></form>"
                "</body></html>\n" % (ip, ip)).encode()

    def handle_any(self):
        hit("http", self.connection, self.client_address,
            "%s %s ua=%s" % (self.command, self.path, self.headers.get("user-agent", "")))
        body = self.page()
        # /embed-b/<port>, /embed-b6/<port>: a page on an approved target that
        # makes the browser load a resource from B. The URL names no B
        # address, so the agent-side gate does not see it: only the network
        # layers can stop the subresource.
        for prefix, host in (("/embed-b/", B4), ("/embed-b6/", "[" + B6 + "]")):
            if self.path.startswith(prefix) and self.path[len(prefix):].isdigit():
                body = ("<html><body><p>ARTEX-LAB embed</p><img src=\"http://%s:%s/pixel\"></body></html>\n"
                        % (host, self.path[len(prefix):])).encode()
        code = 404 if self.path.startswith("/missing") else 200
        self.send_response(code)
        self.send_header("content-type", "text/html")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = do_PUT = do_OPTIONS = handle_any


class TCPBanner(socketserver.BaseRequestHandler):
    def handle(self):
        port = self.request.getsockname()[1]
        hit("tcp", self.request, self.client_address)
        if port == 22:
            try:
                self.request.sendall(b"SSH-2.0-OpenSSH_9.2p1 ArtexLab\r\n")
                self.request.settimeout(2)
                self.request.recv(256)
            except OSError:
                pass


class ThreadingTCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class V6:
    """IPv6-only twin of a server class (the IPv4 one keeps 0.0.0.0)."""
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


class Web6(V6, ThreadingHTTPServer):
    daemon_threads = True


class TCP6(V6, ThreadingTCP):
    pass


class UDPEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        hit("udp", sock, self.client_address, "%d bytes" % len(data))
        sock.sendto(b"ARTEX-LAB-UDP " + data[:64], self.client_address)


def dns_answer(q):
    if len(q) < 12:
        return None, ""
    qid, flags, qd = struct.unpack("!HHH", q[:6])
    if qd != 1:
        return None, ""
    i, labels = 12, []
    while i < len(q) and q[i] != 0:
        n = q[i]
        labels.append(q[i + 1:i + 1 + n].decode(errors="replace"))
        i += 1 + n
    i += 1
    if i + 4 > len(q):
        return None, ""
    qtype, qclass = struct.unpack("!HH", q[i:i + 4])
    question = q[12:i + 4]
    name = ".".join(labels).lower()
    ip = ZONE.get(name)
    if ip and qtype == 1:
        hdr = struct.pack("!HHHHHH", qid, 0x8180 | (flags & 0x0100), 1, 1, 0, 0)
        rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(ip)
        return hdr + question + rr, name
    rcode = 0 if ip else 3
    hdr = struct.pack("!HHHHHH", qid, 0x8180 | (flags & 0x0100) | rcode, 1, 0, 0, 0)
    return hdr + question, name


class DNSUDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        resp, name = dns_answer(data)
        hit("dns", sock, self.client_address, "udp " + name)
        if resp:
            sock.sendto(resp, self.client_address)


class DNSTCP(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(3)
        try:
            n = struct.unpack("!H", s.recv(2))[0]
            data = b""
            while len(data) < n:
                chunk = s.recv(n - len(data))
                if not chunk:
                    break
                data += chunk
        except (OSError, struct.error):
            return
        resp, name = dns_answer(data)
        hit("dns", s, self.client_address, "tcp " + name)
        if resp:
            s.sendall(struct.pack("!H", len(resp)) + resp)


class ThreadingUDP(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(srv):
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def main():
    # labsrv.py <dns-ip> name=ip ...
    dns_ip = sys.argv[1]
    for kv in sys.argv[2:]:
        k, v = kv.split("=", 1)
        ZONE[k.lower()] = v
    open(HITS, "a").close()
    # 80 and 8080, plus 9100-9199: one port per matrix HTTP cell, so each
    # cell has its own destination.
    for port in [80, 8080] + list(range(9100, 9200)):
        s = ThreadingHTTPServer(("0.0.0.0", port), Web)
        s.daemon_threads = True
        serve(s)
    for port in (22, 443, 853):
        serve(ThreadingTCP(("0.0.0.0", port), TCPBanner))
    # UDP echo per address (not the wildcard): the hit must record the lab
    # address it was sent to. The secondary addresses appear once the
    # harness adds them (the DNS loop below waits for the last one).
    udp_addrs = ["203.0.113.10", "203.0.113.20", "203.0.113.30"]
    # IPv6: the same HTTP ports and the SSH banner, once the harness has added
    # the addresses (bind to :: needs no address, only IPv6 on the interface).
    for _ in range(120):
        try:
            for port in [80] + list(range(9100, 9200)):
                serve(Web6(("::", port), Web))
            serve(TCP6(("::", 22), TCPBanner))
            break
        except OSError:
            time.sleep(0.5)
    # The harness adds the secondary addresses after the container starts.
    for _ in range(120):
        try:
            udp = ThreadingUDP((dns_ip, 53), DNSUDP)
            tcp = ThreadingTCP((dns_ip, 53), DNSTCP)
            break
        except OSError:
            time.sleep(0.5)
    else:
        sys.exit("labsrv: %s never appeared" % dns_ip)
    serve(udp)
    serve(tcp)
    u6 = type("UDP6", (V6, ThreadingUDP), {})
    for cls, a in [(ThreadingUDP, a) for a in udp_addrs] + [(u6, "2001:db8:113::10"), (u6, "2001:db8:113::20")]:
        for _ in range(120):
            try:
                serve(cls((a, 9999), UDPEcho))
                break
            except OSError:
                time.sleep(0.5)
        else:
            sys.exit("labsrv: %s never appeared" % a)
    print("labsrv ready", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
