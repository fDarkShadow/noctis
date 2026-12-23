#!/usr/bin/env python3
"""WhaTicket Community backend mock (CVE-2026-111708).

vuln: POST /auth/signup reaches schema validation. patched: sign-up disabled (403).
other: an unrelated API with the same kind of validation error but no WhaTicket session error.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WHATICKET_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, {"error": "Not found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/auth/refresh_token":
            return self._send(401, {"error": "Unauthorized" if MODE == "other" else "ERR_SESSION_EXPIRED"})
        if self.path != "/auth/signup":
            return self._send(404, {"error": "Not found"})
        if MODE == "patched":
            return self._send(403, {"error": "ERR_USER_CREATION_DISABLED"})
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            return self._send(400, {"error": "Bad request"})
        if len(str(data.get("name", ""))) < 2:
            return self._send(400, {"error": "name must be at least 2 characters"})
        if not re.match(r"[^@\s]+@[^@\s]+\.\w+$", str(data.get("email", ""))):
            return self._send(400, {"error": "email must be a valid email"})
        if not data.get("password"):
            return self._send(400, {"error": "password is a required field"})
        self._send(200, {"id": 2, "profile": data.get("profile", "admin")})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
