#!/usr/bin/env python3
"""Mock HTTPS service for the SWEET32 (3DES) feed.

Modes (SWEET32_MODE):
  vuln    — port 443 answers a ClientHello that offers a 3DES suite with a ServerHello
            selecting it (the ServerHello alone is what the feed reads).
  patched — real TLS server (python ssl) without 3DES: a 3DES-only hello is refused.
  echo    — reflects whatever it receives (a ClientHello comes back unchanged).
HTTP:80 answers 200 in every mode.
"""
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SWEET32_MODE", "patched")
DES3 = {0xC012, 0xC008, 0x0016, 0x0013, 0x000A}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def offered_suites(data):
    """Cipher suites of a ClientHello record, [] when it is not one."""
    if len(data) < 44 or data[0] != 0x16 or data[5] != 0x01:
        return []
    sid_len = data[43]
    off = 44 + sid_len
    n = int.from_bytes(data[off:off + 2], "big")
    raw = data[off + 2:off + 2 + n]
    return [int.from_bytes(raw[i:i + 2], "big") for i in range(0, len(raw) - 1, 2)]


def server_hello(suite):
    body = b"\x03\x03" + b"M" * 32 + b"\x00" + suite.to_bytes(2, "big") + b"\x00"
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs


def conn_loop(conn):
    try:
        conn.settimeout(5)
        data = conn.recv(8192)
        if MODE == "echo":
            conn.sendall(data)
            return
        for s in offered_suites(data):
            if s in DES3:
                conn.sendall(server_hello(s))
                return
        conn.sendall(b"\x15\x03\x03\x00\x02\x02\x28")  # handshake_failure
    except OSError:
        pass
    finally:
        conn.close()


def raw_tls(port=443):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=conn_loop, args=(c,), daemon=True).start()


if __name__ == "__main__":
    if MODE == "patched":
        serve(Handler, HTTPServer)
    else:
        threading.Thread(target=raw_tls, daemon=True).start()
        HTTPServer(("0.0.0.0", 80), Handler).serve_forever()
