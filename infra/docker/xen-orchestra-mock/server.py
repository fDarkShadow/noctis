#!/usr/bin/env python3
"""Xen Orchestra /signin and the /api/ WebSocket session.signIn (CVE-2026-91976).
Modes (XO_MODE): vuln, patched, other (not Xen Orchestra but answering "invalid credentials")."""
import base64
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("XO_MODE", "patched")
TITLE = "Other Console" if MODE == "other" else "Xen Orchestra"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if (self.headers.get("Upgrade") or "").lower() == "websocket" and self.path == "/api/":
            self._websocket()
        elif self.path == "/signin":
            self._send(200, f"<!DOCTYPE html><html><head><title>{TITLE}</title></head><body></body></html>")
        else:
            self._send(404, "Not found")

    def _websocket(self):
        self.protocol_version = "HTTP/1.1"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(
            (self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode())
        self.end_headers()
        self.close_connection = True
        self.connection.settimeout(10)
        try:
            head = self.rfile.read(2)
            if len(head) < 2 or head[0] != 0x81 or head[1] & 0x7F >= 126:
                return
            mask = self.rfile.read(4)
            body = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(head[1] & 0x7F)))
            password = json.loads(body)["params"].get("password")
            if MODE == "patched" and not isinstance(password, str):
                error = {"message": "invalid parameters", "code": 10}
            else:
                error = {"message": "invalid credentials", "code": 3}
            data = json.dumps({"error": error, "id": 1, "jsonrpc": "2.0"}, separators=(",", ":")).encode()
            self.wfile.write(b"\x81" + bytes([len(data)]) + data)
        except (OSError, ValueError, KeyError):
            pass


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
