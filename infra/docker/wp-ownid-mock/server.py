#!/usr/bin/env python3
"""WordPress with OwnID Passwordless Login 1.3.4: unconfigured (vuln) or with a shared secret (patched).

MOCK_VARIANT: subdir (site under /blog), catchall (every POST is redirected to the dashboard).
"""
import os
import base64
import hashlib
import hmac
import json
import time
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OWNID_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        prefix = "/blog" if VARIANT == "subdir" else ""
        redirect = [("Location", "http://mock" + prefix + "/wp-admin/user/")]
        if VARIANT == "catchall":
            self._send(302, "", headers=redirect)
        elif self.path != prefix + "/?rest_route=/ownid/v1/login-with-jwt":
            self._send(404, "Not found")
        elif self._valid(form.get("jwt", [""])[0]):
            self._send(302, "", "application/json", redirect)
        else:
            self._send(200, "", "application/json")

    def _valid(self, token):
        secret = b"" if MODE == "vuln" else b"configured-shared-secret"
        try:
            head, claims, signature = token.split(".")
            exp = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))["exp"]
        except (ValueError, KeyError):
            return False
        mac = hmac.new(secret, (head + "." + claims).encode(), hashlib.sha256).digest()
        return exp > time.time() and signature == base64.urlsafe_b64encode(mac).decode().rstrip("=")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
