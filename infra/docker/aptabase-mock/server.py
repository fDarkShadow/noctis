#!/usr/bin/env python3
"""Self-hosted Aptabase sign-in links (CVE-2026-125758). Modes (APTABASE_MODE): vuln, patched, other (unrelated catch-all)."""
import base64
import hashlib
import hmac
import json
import time
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("APTABASE_MODE", "patched")
# vuln keeps the compose example; patched has its own random secret.
SECRET = b"c4rI4x8kz5DgKJ1is5Eiu9bNncSQ6ROD" if MODE == "vuln" else os.urandom(32).hex().encode()


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def accepted(token):
    try:
        head, claims, sig = token.split(".")
        if sig != b64(hmac.new(SECRET, f"{head}.{claims}".encode(), hashlib.sha256).digest()):
            return False
        data = json.loads(base64.urlsafe_b64decode(claims + "=="))
        return data["iss"] == "aptabase-sh" and data["exp"] > time.time() and data["type"] == "SignIn"
    except (ValueError, KeyError, TypeError):
        return False

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        base = "http://%s" % self.headers.get("Host")
        if MODE == "other":
            self._send(302, "", "text/html", [("Location", base + "/")])
        elif path == "/api/_auth/providers":
            self._send(200, '{"github":false,"google":false}')
        elif path == "/api/_auth/continue" and query.startswith("token="):
            target = "/" if accepted(query[6:]) else "/auth?error=invalid"
            self._send(302, "", "text/html", [("Location", base + target)])
        else:
            self._send(404, "{}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
