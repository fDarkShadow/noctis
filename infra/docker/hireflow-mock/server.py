#!/usr/bin/env python3
"""HireFlow mock: vuln (public secret, injectable login), patched, other (another product), open (dashboard
public), anylogin (redirects every login)."""
import os
import re
import base64
import hashlib
import hmac
import json
import secrets
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _user(self):
        secret = b"supersecret123" if MODE == "vuln" else secrets.token_bytes(32)
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name != "session" or value.count(".") != 2:
                continue
            signed, _, sig = value.rpartition(".")
            key = hmac.new(secret, b"cookie-session", hashlib.sha1).digest()
            good = base64.urlsafe_b64encode(hmac.new(key, signed.encode(), hashlib.sha1).digest()).rstrip(b"=")
            if hmac.compare_digest(good, sig.encode()):
                data, stamp = signed.split(".")
                age = time.time() - int.from_bytes(base64.urlsafe_b64decode(stamp + "=" * (-len(stamp) % 4)), "big")
                if not 0 <= age <= 31 * 86400:
                    continue
                return json.loads(base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)))
        return None

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if MODE == "other" or self.path != "/login":
            return self._send(404, "Not Found")
        if MODE == "anylogin":
            return self._send(302, "", headers=[("Location", "/dashboard")])
        user = parse_qs(raw).get("username", [""])[0]
        cond = re.fullmatch(r"noctis[0-9a-f]+' OR (\d+)=(\d+) -- ", user)
        if MODE == "vuln" and cond and cond.group(1) == cond.group(2):
            return self._send(302, "", headers=[("Location", "/dashboard")])
        self._send(200, "<html><head><title>HireFlow \u2014 Login</title></head><body>Invalid credentials</body></html>")

    def do_GET(self):
        if MODE == "other":
            return self._send(404, "Not Found")
        if self.path == "/login":
            return self._send(200, "<html><head><title>HireFlow \u2014 Login</title></head><body>Sign in</body></html>")
        if self.path == "/dashboard":
            user = self._user()
            if user is None and MODE != "open":
                return self._send(302, "", headers=[("Location", "/login")])
            name = (user or {}).get("username", "guest")
            return self._send(200, "<div class=\"user-chip\"><span>%s</span></div><h1>Dashboard</h1>" % name)
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
