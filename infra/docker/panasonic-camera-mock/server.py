#!/usr/bin/env python3
"""Panasonic IP camera mock — /admin/index.html behind HTTP Digest auth, default accounts.

The server validates Digest responses for real (RFC 2617, qop=auth, MD5).
PANA_MODE: vuln (account PANA_USER/PANA_PASS accepted, default admin/12345) |
patched (strong password) | acceptall (honeypot: any Authorization header -> 200).
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("PANA_MODE", "patched")
USER = os.environ.get("PANA_USER", "admin")
PASS = os.environ.get("PANA_PASS", "12345") if MODE != "patched" else "S7rong-P4ss-9f3a1c"
REALM = "Panasonic Network Device"
NONCE = "dcd98b7102dd2f0e8b11d0f600bfb0c0"


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, extra=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _authorized(self, auth):
        if MODE == "acceptall":
            return True
        f = dict(re.findall(r'(\w+)="?([^",]*)"?', auth))
        if f.get("username") != USER or f.get("nonce") != NONCE:
            return False
        ha1 = md5("%s:%s:%s" % (USER, REALM, PASS))
        ha2 = md5("GET:" + f.get("uri", ""))
        exp = md5("%s:%s:%s:%s:%s:%s" % (ha1, NONCE, f.get("nc", ""), f.get("cnonce", ""), f.get("qop", ""), ha2))
        return f.get("response") == exp

    def do_GET(self):
        if urlsplit(self.path).path != "/admin/index.html":
            self._send(404, "Not found")
            return
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Digest ") and self._authorized(auth):
            self._send(200, "<html><head><title>Network Camera - Admin</title></head><body>Setup</body></html>")
            return
        self._send(401, "Unauthorized", {
            "WWW-Authenticate": 'Digest realm="%s", nonce="%s", qop="auth"' % (REALM, NONCE)})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
