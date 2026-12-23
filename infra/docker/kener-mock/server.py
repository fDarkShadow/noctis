#!/usr/bin/env python3
"""Kener password reset token check (CVE-2026-116747).

KENER_MODE=vuln     tokens signed with DUMMY_SECRET pass verification
KENER_MODE=patched  no token signed by a client passes (strong key, or 4.1.10 without a key)
KENER_MODE=echo     answers "User does not exist" to every token (a server that proves nothing)
"""
import base64
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("KENER_MODE", "patched")


def signed_with(token, key):
    try:
        head, claims, sig = token.split(".")
        want = hmac.new(key, f"{head}.{claims}".encode(), hashlib.sha256).digest()
        got = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
        data = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))
        return hmac.compare_digest(want, got) and "email" in data and "generatedAt" in data
    except ValueError:
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        if self.path != "/account/forgot/api/password-reset":
            return self._send(404, {"message": "Not Found"})
        try:
            token = json.loads(raw)["receivedToken"]
        except (ValueError, KeyError):
            return self._send(400, {"error": "Token is required"})
        if MODE == "echo" or (MODE == "vuln" and signed_with(token, b"DUMMY_SECRET")):
            return self._send(401, {"error": "User does not exist"})
        return self._send(400, {"error": "Invalid or expired token"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
