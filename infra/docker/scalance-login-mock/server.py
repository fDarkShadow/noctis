#!/usr/bin/env python3
"""Siemens SCALANCE web login mock (nonceA / siemens_ad_session digest login).

SCALANCE_MODE:
  vuln       admin:admin accepted (md5 over user:password:nonceA); other digests rejected
  patched    default password changed: every digest rejected
  acceptall  honeypot: any digest accepted (the random-password control must suppress the finding)
"""
import hashlib
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("SCALANCE_MODE", "patched")
SESSIONS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            return self._send(404, "Not found")
        sid = secrets.token_hex(8)
        nonce = secrets.token_hex(8)
        SESSIONS[sid] = nonce
        self._send(200, '<html><head><title>SCALANCE Login</title></head><body><form method=post>'
                        '<input type="hidden" name="nonceA" value="%s"></form></body></html>' % nonce,
                   {"Set-Cookie": "siemens_ad_session=%s; path=/" % sid})

    def do_POST(self):
        data = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
        m = re.search(r"siemens_ad_session=([^;]+)", self.headers.get("Cookie", ""))
        nonce = SESSIONS.get(m.group(1)) if m else None
        enc = data.get("encoded", [""])[0]
        ok = False
        if nonce and data.get("nonceA", [""])[0] == nonce and ":" in enc:
            user, digest = enc.split(":", 1)
            good = hashlib.md5(("admin:admin:" + nonce).encode()).hexdigest()
            ok = MODE == "acceptall" or (MODE == "vuln" and user == "admin" and digest == good)
        if ok:
            self._send(200, "<html><head><title>Login Successful</title></head><body>Welcome</body></html>")
        else:
            self._send(200, "<html><head><title>Login Failed</title></head><body>Invalid login</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
