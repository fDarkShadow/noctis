#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# Outstatic /api/outstatic/user: verifies the ost_token HS256 cookie like the real handler.
import base64
import hashlib
import hmac

MODE = os.environ.get("OUTSTATIC_MODE", "patched")
SECRET = (b"l1f3154n4dv3ntur3st4yS7r0n9s3cr3t" if MODE == "vuln"
          else b"a-long-random-operator-secret-0123456789")


def session(cookie):
    for part in (cookie or "").split(";"):
        name, _, token = part.strip().partition("=")
        if name != "ost_token" or token.count(".") != 2:
            continue
        head, payload, sig = token.split(".")
        good = base64.urlsafe_b64encode(
            hmac.new(SECRET, f"{head}.{payload}".encode(), hashlib.sha256).digest()).rstrip(b"=")
        if hmac.compare_digest(good.decode(), sig):
            return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return None


class Handler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        if not isinstance(body, bytes):
            body = (body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if os.environ.get("OUTSTATIC_ECHO"):
            return self._send(200, self.headers.get("Cookie", ""), "text/plain")
        if self.path == "/api/outstatic/user":
            return self._send(200, {"session": session(self.headers.get("Cookie"))})
        self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)

