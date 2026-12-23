#!/usr/bin/env python3
"""Self-hosted Dokploy e-mail verification (CVE-2026-45631). Modes (DOKPLOY_MODE): vuln, patched (route disabled),
secret (affected version with its own secret), other (answers every token with USER_NOT_FOUND)."""
import base64
import hashlib
import hmac
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DOKPLOY_MODE", "patched")
SECRET = os.urandom(32).hex().encode() if MODE == "secret" else b"better-auth-secret-123456789"


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def verify(token):
    try:
        head, claims, sig = token.split(".")
        if sig != b64(hmac.new(SECRET, f"{head}.{claims}".encode(), hashlib.sha256).digest()):
            return "INVALID_TOKEN"
        data = json.loads(base64.urlsafe_b64decode(claims + "=="))
        if data["exp"] < time.time() or "@" not in data["email"]:
            return "INVALID_TOKEN"
    except (ValueError, KeyError, TypeError):
        return "INVALID_TOKEN"
    return "USER_NOT_FOUND"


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
        path, _, query = self.path.partition("?")
        if MODE == "other" and path.startswith("/api/auth/"):
            self._send(401, '{"message":"User not found","code":"USER_NOT_FOUND"}')
        elif path == "/api/trpc/settings.health":
            self._send(200, '{"result":{"data":{"json":{"status":"ok"}}}}')
        elif path == "/api/auth/verify-email" and query.startswith("token=") and MODE != "patched":
            code = verify(query[6:])
            message = "User not found" if code == "USER_NOT_FOUND" else "Invalid token"
            self._send(401, json.dumps({"message": message, "code": code}, separators=(",", ":")))
        else:
            self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
