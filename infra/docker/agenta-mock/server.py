#!/usr/bin/env python3
"""Agenta API mock: admin authorization middleware (CVE-2026-155908)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: AGENTA_AUTH_KEY left unset. patched: random key. open: no authentication on admin paths.
# AGENTA_LEGACY_API=1: the admin routes of releases before 0.96.3.
MODE = os.environ.get("AGENTA_MODE", "patched")

PATH = "/admin/accounts" if os.environ.get("AGENTA_LEGACY_API") else "/admin/simple/accounts/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/openapi.json":
            return self._send(200, {"openapi": "3.1.0", "paths": {PATH: {}}})
        if "/admin/" in self.path and MODE != "open":
            key = "replace-me" if MODE == "vuln" else "0123456789abcdef"
            if self.headers.get("Authorization") != "Access " + key:
                return self._send(401, {"detail": {"message": "Unauthorized"}})
        self._send(404, {"detail": "Not Found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
