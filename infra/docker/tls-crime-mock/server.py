#!/usr/bin/env python3
"""Mock HTTPS service for the CRIME feed (TLS compression / SPDY advertisement).

Modes (CRIME_MODE):
  comp     port 443 answers a ClientHello that offers compression with a ServerHello selecting DEFLATE.
  npn      the ServerHello carries an NPN extension listing spdy/3.1 and http/1.1 (null compression).
  alpn     the ServerHello carries an ALPN extension selecting spdy/3.1.
  patched  real TLS server (python ssl): no compression, no SPDY.
  echo     reflects whatever it receives (a ClientHello comes back unchanged).
HTTP:80 answers 200 in every mode.
"""
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CRIME_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def offered_compression(data):
    """Compression methods of a ClientHello record, [] when it is not one."""
    if len(data) < 44 or data[0] != 0x16 or data[5] != 0x01:
        return []
    off = 44 + data[43]
    n = int.from_bytes(data[off:off + 2], "big")
    off += 2 + n
    return list(data[off + 1:off + 1 + data[off]])


def ext(t, d):
    return t.to_bytes(2, "big") + len(d).to_bytes(2, "big") + d


def server_hello(comp, exts):
    body = b"\x03\x03" + b"M" * 32 + b"\x00" + b"\x00\x2f" + bytes([comp])
    if exts:
        body += len(exts).to_bytes(2, "big") + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs


def conn_loop(conn):
    try:
        conn.settimeout(5)
        data = conn.recv(8192)
        if MODE == "echo":
            conn.sendall(data)
            return
        offered = offered_compression(data)
        if not offered:
            conn.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
        elif MODE == "comp" and 1 in offered:
            conn.sendall(server_hello(1, b""))
        elif MODE == "npn":
            lst = b"\x08spdy/3.1\x08http/1.1"
            conn.sendall(server_hello(0, ext(0x3374, lst)))
        elif MODE == "alpn":
            proto = b"\x08spdy/3.1"
            conn.sendall(server_hello(0, ext(0x0010, len(proto).to_bytes(2, "big") + proto)))
        else:
            conn.sendall(server_hello(0, b""))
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
        threading.Thread(target=raw_tls, args=(int(os.environ.get("TLS_PORT", "443")),), daemon=True).start()
        HTTPServer(("0.0.0.0", int(os.environ.get("HTTP_PORT", "80"))), Handler).serve_forever()
