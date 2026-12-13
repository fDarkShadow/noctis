#!/usr/bin/env python3
"""Axis devices default credentials mock (HTTP Digest, MD5, qop=auth).

AXIS_DC_MODE:
  vuln     root / pass is the account password
  patched  the root password was changed (root / pass is refused)
  echo     every Authorization header is accepted: the random-password control suppresses the finding
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AXIS_DC_MODE", "patched")
REALM = "AXIS_ACCC8E012345"
NONCE = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
PASSWORD = "pass" if MODE != "patched" else "Str0ng-Pa55"


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Digest "):
            return False
        if MODE == "echo":
            return True
        f = dict(re.findall(r'(\w+)="?([^",]+)"?', auth))
        if f.get("username") != "root" or f.get("nonce") != NONCE:
            return False
        ha1 = md5("root:%s:%s" % (REALM, PASSWORD))
        ha2 = md5("POST:" + f.get("uri", ""))
        want = md5(":".join([ha1, NONCE, f.get("nc", ""), f.get("cnonce", ""), f.get("qop", ""), ha2]))
        return f.get("response") == want

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(n)
        if self.path != "/axis-cgi/param.cgi":
            return self._send(404, "Not found")
        if not self._authorized():
            return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Digest realm="%s", nonce="%s", algorithm=MD5, qop="auth"' % (REALM, NONCE)})
        self._send(200, "<definitions/>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
