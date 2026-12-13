#!/usr/bin/env python3
"""Areca RAID Storage Manager mock (HTTP Digest, realm "Raid Console"). ARECA_MODE: vuln (admin/0000 accepted),
patched (a different password is set), acceptall (any Digest response is accepted -> random-password control suppresses)."""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ARECA_MODE", "patched")
PASSWORD = "0000" if MODE in ("vuln", "acceptall") else "Str0ng-Areca-pw"
REALM = "Raid Console"
NONCE = "7e5c0f9a1b2d3c4e"
PAGE = b"<html><head><title>Raid Storage Manager</title></head><body>Areca</body></html>"


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _valid(self):
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Digest "):
            return False
        f = dict(re.findall(r'(\w+)="?([^",]+)"?', auth))
        if f.get("username") != "admin" or f.get("nonce") != NONCE:
            return False
        if MODE == "acceptall":
            return True
        ha1 = md5("admin:%s:%s" % (REALM, PASSWORD))
        ha2 = md5("GET:" + f.get("uri", "/"))
        want = md5("%s:%s:%s:%s:%s:%s" % (ha1, NONCE, f.get("nc"), f.get("cnonce"), f.get("qop"), ha2))
        return f.get("response") == want

    def do_GET(self):
        if self.path.split("?")[0] != "/":
            return self._send(404, b"Not found")
        if self._valid():
            return self._send(200, PAGE)
        self._send(401, b"Unauthorized", [("WWW-Authenticate", 'Digest realm="%s", nonce="%s", qop="auth"' % (REALM, NONCE))])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
