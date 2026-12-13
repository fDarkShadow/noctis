#!/usr/bin/env python3
"""Seagate Personal Cloud Media Server mock — POST /api/external/8.0/simple_sharing.SimpleSharing.list_users.

SPU_MODE:
  vuln     list_users returns a user list with e-mail fields without a login
  patched  the API answers 401 (authentication required)
  always   every POST to the API returns the user list (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SPU_MODE", "patched")
USERS = '{"user_list": [{"username": "admin", "email": "admin@example.test"}]}'
API = "/api/external/8.0/simple_sharing.SimpleSharing."


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        self.rfile.read(n)
        p = urlsplit(self.path).path
        if not p.startswith(API):
            return self._send(404, "Not found")
        if MODE == "always" or (MODE == "vuln" and p == API + "list_users"):
            return self._send(200, USERS)
        if MODE == "patched":
            return self._send(401, '{"error": "authentication required"}')
        self._send(404, '{"error": "unknown method"}')

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
