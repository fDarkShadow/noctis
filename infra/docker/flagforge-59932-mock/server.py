#!/usr/bin/env python3
"""FlagForge resource API (CVE-2025-59932). Modes (FLAGFORGE_MODE): vuln, patched (session required),
other (another site with the same API), catchall (FlagForge home, every request answers the same HTML)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FLAGFORGE_MODE", "patched")
TITLE = "Other Portal" if MODE == "other" else "FlagForge"
HOME = f"<html><head><title>{TITLE}</title></head><body></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/" or MODE == "catchall":
            self._send(200, HOME, "text/html")
        else:
            self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            self._send(200, HOME, "text/html")
        elif self.path != "/api/resources":
            self._send(404, "Not Found", "text/plain")
        elif MODE == "patched":
            self._send(401, '{"success":false,"error":"Not authenticated"}')
        else:
            self._send(400, '{"success":false,"message":"All fields are required"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
