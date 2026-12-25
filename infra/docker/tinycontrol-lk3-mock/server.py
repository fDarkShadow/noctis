#!/usr/bin/env python3
"""Tinycontrol LK3 settings backup. Modes: vuln, patched (401), blanket (same content for any path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LK3_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

BACKUP = b"\x00\x01\x020upassword\x00user\x00ZHVtbXk=\x00admin\x00ZHVtbXk=\x00pool.ntp.org\x00"


class LK3(Handler):
    def do_GET(self):
        if MODE == "blanket" or (MODE == "vuln" and self.path == "/lk3_settings.bin"):
            self._send(200, BACKUP, "application/octet-stream")
        elif self.path == "/lk3_settings.bin":
            self._send(401, "Unauthorized")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(LK3, HTTPServer)
