#!/usr/bin/env python3
"""Mock for CVE-2026-62302.
Modes (MYTUBE_MODE): vuln (1.10.2, login enabled), patched (1.10.3), open (login disabled), other (not MyTube)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MYTUBE_MODE", "patched")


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
        if MODE in ("vuln", "patched", "open") and self.path == "/api/settings/password-enabled":
            required = "false" if MODE == "open" else "true"
            return self._send(200, '{"enabled":%s,"loginRequired":%s,"visitorUserEnabled":true,'
                              '"isVisitorPasswordSet":false,"websiteName":"MyTube"}' % (required, required),
                              "application/json")
        if MODE in ("vuln", "open") and self.path.startswith("/images/"):
            return self._send(404, "Not Found", "text/plain")
        if MODE == "patched" and self.path.startswith("/images/"):
            return self._send(401, '{"success":false,"error":"Authentication required."}', "application/json")
        self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
