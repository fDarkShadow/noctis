#!/usr/bin/env python3
"""Siemens SCALANCE web login mock — nonce/MD5 challenge login with admin/admin.

SCALANCE_MODE:
  vuln     admin:admin digest accepted ("Login Successful"), anything else gets the login page
  patched  admin password changed: no digest the scanner can build is accepted
  always   every login attempt returns the Login Successful page (must stay clean)
"""
import hashlib
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SCALANCE_MODE", "patched")
PASSWORD = "admin" if MODE in ("vuln",) else "Zx9-changed-pw"
NONCES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            return self._send(404, "Not found")
        sid = secrets.token_hex(8)
        nonce = secrets.token_hex(8)
        NONCES[sid] = nonce
        self._send(200, '<html><title>SCALANCE Login</title><form><input type="hidden" name="nonceA" value="%s"></form></html>' % nonce,
                   {"Set-Cookie": "siemens_ad_session=%s; path=/" % sid})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        q = parse_qs(self.rfile.read(n).decode("latin-1"))
        cookie = self.headers.get("Cookie", "")
        sid = cookie.split("siemens_ad_session=")[-1].split(";")[0] if "siemens_ad_session=" in cookie else ""
        nonce = NONCES.get(sid, "")
        enc = q.get("encoded", [""])[0]
        want = "admin:" + hashlib.md5(("admin:%s:%s" % (PASSWORD, nonce)).encode()).hexdigest()
        if MODE == "always" or (nonce and enc == want):
            self._send(200, "<html><title>Login Successful</title></html>")
        else:
            self._send(200, "<html><title>SCALANCE Login</title><p>failed</p></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
