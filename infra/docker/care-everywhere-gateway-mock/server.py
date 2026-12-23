#!/usr/bin/env python3
"""Care Everywhere Gateway WildFly 8.2 management mock (HTTP Digest, no qop, single-use nonces).
CE_MODE: vuln (built-in account accepted), patched (password changed), acceptall (any response accepted:
the random-password control must suppress the finding)."""
import hashlib
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CE_MODE", "patched")
PASSWORD = "l0g1nnatick" if MODE == "vuln" else "Changed-Str0ng-pw"
REALM = "ManagementRealm"
NONCES = set()
ROOT = (b'{"management-major-version" : 2, "management-micro-version" : 0, "management-minor-version" : 2, '
        b'"release-codename" : "Tweek", "release-version" : "8.2.0.Final"}')


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ct)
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
        nonce = f.get("nonce")
        if f.get("username") != "CEAdmin" or nonce not in NONCES:
            return False
        NONCES.discard(nonce)
        if MODE == "acceptall":
            return True
        ha1 = md5("CEAdmin:%s:%s" % (REALM, PASSWORD))
        ha2 = md5("GET:" + f.get("uri", ""))
        return f.get("response") == md5("%s:%s:%s" % (ha1, nonce, ha2))

    def do_GET(self):
        if self.path != "/management":
            return self._send(404, b"Not found")
        if self._valid():
            return self._send(200, ROOT, "application/json; charset=utf-8")
        nonce = secrets.token_hex(16)
        NONCES.add(nonce)
        self._send(401, b"<html><head><title>Error</title></head><body>401 - Unauthorized</body></html>",
                   extra=[("WWW-Authenticate", 'Digest realm="%s",domain="/management",nonce="%s",'
                           'opaque="00000000000000000000000000000000",algorithm=MD5' % (REALM, nonce))])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
