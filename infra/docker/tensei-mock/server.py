#!/usr/bin/env python3
"""Tensei mock for CVE-2026-129552.
Modes (TENSEI_MODE): vuln (default JWT key), patched (JWT_SECRET set), open (accepts any token: the
control request must keep it from being reported), other (another application)."""
import base64
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TENSEI_MODE", "patched")
KEY = b"auth-secret-key" if MODE == "vuln" else b"a-long-random-secret-of-this-install"


def b64(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def user_of(token):
    try:
        head, body, sig = token.split(".")
        good = hmac.new(KEY, (head + "." + body).encode(), hashlib.sha256).digest()
        if MODE != "open" and not hmac.compare_digest(good, b64(sig)):
            return None
        return json.loads(b64(body))["id"]
    except (ValueError, KeyError):
        return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other" or self.path != "/api/me":
            return self._send(404, {"message": "Not Found"})
        auth = self.headers.get("Authorization", "")
        uid = user_of(auth[7:]) if auth.startswith("Bearer ") else None
        if uid != 1:
            return self._send(400, {"message": "Unauthorized."})
        return self._send(200, {"data": {"id": 1, "roles": None, "email": "admin@example.com",
                                         "blocked": False, "allRoles": [], "allPermissions": []}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
