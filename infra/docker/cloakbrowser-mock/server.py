#!/usr/bin/env python3
"""cloakserve seed handling (CVE-2026-45727). Modes (CLOAKSERVE_MODE): vuln (0.3.27), patched (0.3.28),
other (unrelated server that answers 500 to the probe)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("CLOAKSERVE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _crash(self):
        self._send(500, "500 Internal Server Error\n\nServer got itself in trouble", "text/plain; charset=utf-8")

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/":
            if MODE == "other":
                self._send(200, '{"status": "ok"}')
            else:
                self._send(200, '{"status": "ok", "active": 0, "processes": {}}')
        elif path == "/json/version":
            seed = parse_qs(query).get("fingerprint", [""])[0]
            if MODE == "patched" and not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", seed):
                self._send(400, '{"error": "Invalid fingerprint seed"}')
            elif "\x00" in seed:
                self._crash()
            else:
                self._send(200, '{"Browser": "Chrome/146.0.0.0"}')
        else:
            self._send(404, "404: Not Found", "text/plain; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
