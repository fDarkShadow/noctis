#!/usr/bin/env python3
"""Fanvil x7a diagnostic ping websocket mock (CVE-2025-70518). Nothing is executed.

FANVIL_MODE: vuln (the echo is evaluated), blind (no output, callback only), patched (401 without a
session) or other (a websocket that just repeats the message).
"""
import base64
import hashlib
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("FANVIL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, *args):
        pass

    def do_GET(self):
        key = self.headers.get("Sec-WebSocket-Key")
        if self.path != "/Ping" or not key or MODE == "patched":
            self.send_response(401 if self.path == "/Ping" else 404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept.decode())
        self.end_headers()
        self.close_connection = True
        head = self.rfile.read(2)
        if len(head) < 2:
            return
        n = head[1] & 0x7F
        if n == 126:
            n = int.from_bytes(self.rfile.read(2), "big")
        mask = self.rfile.read(4)
        data = bytes(c ^ mask[i % 4] for i, c in enumerate(self.rfile.read(n))).decode("latin-1")
        self._text(f"Ping {data} failed")
        url = re.search(r"wget -q -O /dev/null (http://\S+?)\|\|", data)
        if MODE in ("vuln", "blind") and url:
            try:
                urllib.request.urlopen(url.group(1), timeout=5).read()
            except OSError:
                pass
        echo = re.search(r";echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", data)
        if MODE == "vuln" and echo:
            self._text(f"NOCTIS{int(echo.group(1)) * int(echo.group(2))}\n")
        self.rfile.read(1)  # keep the socket open until the client leaves

    def _text(self, s):
        b = s.encode("latin-1", "replace")[:125]
        self.wfile.write(bytes([0x81, len(b)]) + b)
        self.wfile.flush()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
