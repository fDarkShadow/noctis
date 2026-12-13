#!/usr/bin/env python3
"""Samsung iPolis default credentials mock (HTTP Digest, MD5, qop=auth).

SI_MODE:
  vuln     admin / 4321 is the account password
  patched  the admin password was changed (admin / 4321 is refused)
  echo     every Authorization header is accepted: the random-password control suppresses the finding
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SI_MODE", "patched")
REALM = "iPolis"
NONCE = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
PASSWORD = "4321" if MODE != "patched" else "Str0ng-Pa55"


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
        if f.get("username") != "admin" or f.get("nonce") != NONCE:
            return False
        ha1 = md5("admin:%s:%s" % (REALM, PASSWORD))
        ha2 = md5("GET:" + f.get("uri", ""))
        want = md5(":".join([ha1, NONCE, f.get("nc", ""), f.get("cnonce", ""), f.get("qop", ""), ha2]))
        return f.get("response") == want

    def do_GET(self):
        if self.path != "/home/monitoring.cgi":
            return self._send(404, "Not found")
        if not self._authorized():
            return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Digest realm="%s", nonce="%s", qop="auth",' % (REALM, NONCE)})
        self._send(200, "<script>var model = \"SNB-5000\"; var devicePort = 80;</script>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
