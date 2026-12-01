#!/usr/bin/env python3
"""Lab SSH server of the P4c/P4d matrix (port 2222, IPv4 and IPv6).

Runs in the lab's network namespace from the image under test, which ships
python3-paramiko. It accepts the user "lab" with the password "labpass" and
answers any exec request with "SSH-OK <local address>" and exit status 0;
other credentials are refused. Every connection is appended to the hits file
(LAB_HITS) as one JSON line, like lab/labsrv.py. Test infrastructure only.
"""

import json
import os
import socket
import threading
import time

import paramiko

HITS = os.environ.get("LAB_HITS", "/hits/ssh.jsonl")
LOCK = threading.Lock()
KEY = paramiko.RSAKey.generate(2048)


def hit(sock, peer, detail):
    local = sock.getsockname()
    rec = {"t": time.time(), "kind": "ssh", "dst": local[0], "port": local[1], "src": peer[0], "detail": detail}
    with LOCK, open(HITS, "a") as f:
        f.write(json.dumps(rec) + "\n")


class Server(paramiko.ServerInterface):
    def __init__(self):
        self.ok = threading.Event()

    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if (username, password) == ("lab", "labpass") else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        self.ok.set()
        return True


def serve_conn(conn, peer):
    hit(conn, peer, "connect")
    local = conn.getsockname()[0]
    t = paramiko.Transport(conn)
    t.add_server_key(KEY)
    srv = Server()
    try:
        t.start_server(server=srv)
        ch = t.accept(20)
        if ch is None:
            return
        if srv.ok.wait(10):
            ch.sendall(("SSH-OK %s\n" % local).encode())
            ch.send_exit_status(0)
            hit(conn, peer, "exec")
        ch.close()
    except Exception:
        pass
    finally:
        t.close()


def listen(family, addr):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, 2222))
    s.listen(16)
    while True:
        conn, peer = s.accept()
        threading.Thread(target=serve_conn, args=(conn, peer), daemon=True).start()


def main():
    open(HITS, "a").close()
    threading.Thread(target=listen, args=(socket.AF_INET6, "::"), daemon=True).start()
    print("lab sshd ready", flush=True)
    listen(socket.AF_INET, "0.0.0.0")


if __name__ == "__main__":
    main()
