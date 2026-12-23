#!/usr/bin/env python3
"""DataBuff ai-apm-web mock. vuln: image secret "dev-secret" and default password; vuln_fallback: code fallback
secret; patched: own secret and password; noverify: accepts any token and any login (not this flaw)."""
import base64
import hashlib
import hmac
import json
import time


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DATABUFF_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _secret(self):
        return {"vuln": b"dev-secret", "vuln_fallback": b"change-me-in-production"}.get(MODE, b"operator-secret-value")

    def _token(self):
        parts = (self.headers.get("Authorization") or "")[7:].split(".")
        if parts == [""]:
            return False
        if MODE == "noverify":
            return True
        if len(parts) != 2:
            return False
        user, exp = unb64(parts[0]).decode().split("|")
        sig = b64(hmac.new(self._secret(), unb64(parts[0]), hashlib.sha256).digest())
        return hmac.compare_digest(sig, parts[1]) and user == "admin" and int(exp) > time.time()

    def do_GET(self):
        if self.path == "/actuator/info":
            return self._send(200, '{"build":{"artifact":"ai-apm-web","name":"ai-apm-web","version":"0.1.10"}}')
        if not self.path.startswith("/webapi/"):
            return self._send(404, '{"status":404}')
        if not self._token():
            return self._send(401, '{"message":"Unauthorized"}')
        if self.path == "/webapi/api/v1/mcp/health":
            return self._send(200, '{"status":"ok"}')
        self._send(404, '{"status":404}')

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/webapi/api/v1/auth/login":
            return self._send(404, '{"status":404}')
        body = json.loads(raw or b"{}")
        default = MODE.startswith("vuln") and body == {"username": "admin", "password": "Databuff@123"}
        if default or MODE == "noverify":
            return self._send(200, json.dumps({"username": "admin", "token": "mock.token"}, separators=(",", ":")))
        self._send(401, '{"message":"bad credentials"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
