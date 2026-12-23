#!/usr/bin/env python3
"""WuKongIM manager API mock: GET /varz behind HS256 tokens.

WUKONGIM_MODE: vuln (built-in secret), patched (configured secret), open (no authentication).
"""
import base64
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WUKONGIM_MODE", "patched")
SECRET = b"secret_wukongim" if MODE == "vuln" else b"5f0c9a1e7d3b4c2a8e6f1b0d9c7a5e31"


def signed(token):
    try:
        head, claims, sig = token.split(".")
    except ValueError:
        return False
    want = hmac.new(SECRET, f"{head}.{claims}".encode(), hashlib.sha256).digest()
    return hmac.compare_digest(base64.urlsafe_b64encode(want).rstrip(b"=").decode(), sig)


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
        if self.path != "/varz":
            return self._send(404, {"error": "not found"})
        auth = self.headers.get("Authorization", "")
        if MODE != "open":
            if not auth:
                return self._send(401, {"error": "Authorization header is required"})
            if not signed(auth.removeprefix("Bearer ")):
                return self._send(401, {"error": "token signature is invalid: signature is invalid"})
        self._send(200, {"server_id": "1001", "server_name": "WuKongIM", "version": "v2.2.5-20260422",
                         "connections": 0, "manager_on": 1, "manager_uid": "____manager"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
