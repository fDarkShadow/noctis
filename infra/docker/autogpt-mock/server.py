#!/usr/bin/env python3
"""AutoGPT Platform GET /api/blocks (CVE-2026-130169). Modes: vuln, patched, open (no authentication)."""
import base64
import hashlib
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("AUTOGPT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/blocks":
            self._send(404, "Not found")
            return
        if MODE != "open" and not self._valid():
            self._send(401, '{"detail":"Invalid token"}', "application/json")
            return
        self._send(200, '[{"id":"x","name":"StoreValueBlock","inputSchema":{}}]', "application/json")

    def _valid(self):
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        parts = token.split(".")
        if len(parts) != 3:
            return False
        # The patched release verifies asymmetric tokens only.
        if MODE != "vuln":
            return False
        # Placeholder secret shipped in AutoGPT's .env.default
        key = b"your-super-secret-jwt-token-with-at-least-32-characters-long"
        expected = base64.urlsafe_b64encode(
            hmac.new(key, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
        ).decode().rstrip("=")
        if not hmac.compare_digest(expected, parts[2]):
            return False
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        return claims.get("aud") == "authenticated" and claims.get("exp", 0) > time.time()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
