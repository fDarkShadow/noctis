#!/usr/bin/env python3
"""marimo mock for CVE-2026-39987: sign-in page, /api/version and the /terminal/ws WebSocket.

MARIMO_MODE  vuln (terminal accepts anyone), patched (403), runmode (old version, terminal refused)
             noauth (fixed version started with --no-token: the terminal accepts anyone)
             other (not marimo: a catch-all that upgrades anything and echoes what it receives)
"""
import base64
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MARIMO_MODE", "patched")
VERSION = {"vuln": "0.22.5", "runmode": "0.22.5"}.get(MODE, "0.23.0")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def do_GET(self):
        if self.path == "/terminal/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
            if MODE in ("vuln", "noauth", "other"):
                self._terminal()
            else:
                self._send(403, "")
        elif self.path == "/auth/login" and MODE != "other":
            self._send(200, "<!DOCTYPE html><html><head><title>marimo</title></head><body>login</body></html>")
        elif self.path == "/api/version" and MODE != "other":
            self._send(200, VERSION, "text/plain; charset=utf-8")
        else:
            self._send(404, "Not found")

    def _frame(self, text):
        data = text.encode()
        self.wfile.write(bytes([0x81, len(data)]) + data)

    def _terminal(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept.decode())
        self.end_headers()
        self._frame("root@mock:/app# ")
        head = self.rfile.read(2)
        if len(head) == 2:
            mask = self.rfile.read(4)
            raw = self.rfile.read(head[1] & 0x7F)
            cmd = bytes(c ^ mask[i % 4] for i, c in enumerate(raw)).decode(errors="replace").strip()
            self._frame(cmd + "\r\n")  # a PTY echoes the typed line
            m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\+(\d+)\)\)", cmd)
            if m and MODE != "other":
                self._frame(f"NOCTIS{int(m[1]) + int(m[2])}\r\n")
        self.close_connection = True


if __name__ == "__main__":
    serve(Handler, HTTPServer)
