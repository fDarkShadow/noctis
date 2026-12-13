#!/usr/bin/env python3
"""Digital Watchdog Spectrum mock — default credentials admin / admin on /api/getCurrentUser.

DWS_MODE:
  vuln     the Digest cookie of admin / admin is accepted (200 + user record).
  patched  the admin password was changed: the default answer is refused (401).
  open     honeypot answering 200 + the user record to any request, with or without cookie (no challenge).
  anycookie  challenge on a bare request, but 200 for every cookie whatever the password.
"""
import base64
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DWS_MODE", "patched")
REALM = "NetworkOptix"
NONCE = "0123456789abcdef"
GUID = "{b5a1f6e0-0000-4000-8000-000000000001}"
PASSWORD = "admin" if MODE in ("vuln",) else "S3cure-Pa55-w0rd"
USER = '{"error":"0","errorString":"","reply":{"id":"{00000000-0000-0000-0000-000000000002}","name":"admin","isAdmin":true}}'


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


def cookie_ok(cookie):
    m = re.search(r"auth=([A-Za-z0-9+/=]+)", cookie or "")
    if not m:
        return False
    try:
        user, nonce, ha2 = base64.b64decode(m.group(1)).decode().split(":")
    except Exception:
        return False
    ha1 = md5("%s:%s:%s" % (user, REALM, PASSWORD))
    return user == "admin" and nonce == NONCE and ha2 == md5("%s:%s:%s" % (ha1, NONCE, md5("GET:")))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/api/getCurrentUser":
            self._send(404, "{}")
            return
        cookie = self.headers.get("Cookie")
        if MODE == "open" or (MODE == "anycookie" and cookie) or (cookie and cookie_ok(cookie)):
            self._send(200, USER)
        else:
            self._send(401, "{}", {"X-server-guid": GUID,
                                   "WWW-Authenticate": 'Digest realm="%s", nonce="%s", algorithm=MD5' % (REALM, NONCE)})

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
