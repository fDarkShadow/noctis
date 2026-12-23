#!/usr/bin/env python3
"""Mock of a Pachno login page (CVE-2026-40044). Modes: vuln (1.0.6), patched (1.0.7),
other (same asset parameter, another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PACHNO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path not in ("/", "/login"):
            return self._send(404, "Not found", "text/plain")
        v = "1.0.7" if MODE == "patched" else "1.0.6"
        desc = "Another tracker" if MODE == "other" else "Pachno, friendly issue tracking"
        self._send(200, f'<html><head><meta name="description" content="{desc}"><link rel="shortcut icon" href="/favicon_inverted.png?bust={v}"></head><body>Log in</body></html>', "text/html")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
