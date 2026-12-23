#!/usr/bin/env python3
"""NodePress API: "vuln" keeps the default JWT secret and the default administrator password."""
import base64
import hashlib
import hmac
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve


def b64d(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def valid(token, secret):
    try:
        head, claims, sig = token.split(".")
        want = hmac.new(secret.encode(), f"{head}.{claims}".encode(), hashlib.sha256).digest()
        data = json.loads(b64d(claims))
        return (hmac.compare_digest(want, b64d(sig)) and data["role"] == "admin" and data["iss"] == "nodepress"
                and data["aud"] == "nodepress-api" and data["exp"] > time.time())
    except (ValueError, KeyError):
        return False

VULN = os.environ.get("NODEPRESS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length).decode(errors="replace")


    def do_GET(self):
        if self.path == "/":
            name = "other-api" if VARIANT == "other" else "nodepress"
            self._send(200, json.dumps({"name": name, "version": "8.5.1"}, separators=(",", ":")))
        else:
            self._send(404, "Not found", "text/plain")

    def _json(self, code, payload):
        self._send(code, json.dumps(payload, separators=(",", ":")))

    def do_POST(self):
        raw = self._body()
        secret = "nodepress-secret" if VULN else "3c0e7a52d1b94f6c8a1e"
        token = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
        # MOCK_VARIANT=oldroute: releases 7.0.0 to 8.1.1
        route = "/admin/check-token" if VARIANT == "oldroute" else "/admin/verify-token"
        if self.path == "/admin/verify-token" and route != self.path:
            self._json(404, {"status": "error", "message": "Cannot POST /admin/verify-token"})
        elif self.path == "/admin/login":
            password = "cm9vdA==" if VULN else "Y2hhbmdlZC1wYXNzd29yZA=="
            if json.loads(raw or "{}").get("password") == password:
                self._json(201, {"status": "success", "message": "Login succeeded", "result": {
                    "token_type": "Bearer", "access_token": "aaa.bbb.ccc", "expires_in": 7200,
                    "refresh_token": "0f1e2d3c"}})
            else:
                self._json(401, {"status": "error", "message": "Password incorrect"})
        elif self.path == "/admin/logout":
            self._json(201, {"status": "success", "message": "Logout succeeded", "result": "ok"})
        elif self.path == route and valid(token, secret):
            self._json(201, {"status": "success", "message": "Token is valid", "result": "ok"})
        else:
            self._json(401, {"status": "error", "message": "Authentication failed"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
