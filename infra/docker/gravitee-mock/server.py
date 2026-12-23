#!/usr/bin/env python3
"""Gravitee Management API mock (CVE-2020-37281). GRAVITEE_MODE: vuln (default secret), patched (changed secret),
acceptall (accepts any token: must stay clean), other (accepts the token but is not Gravitee)."""
import base64
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GRAVITEE_MODE", "patched")
SECRET = "noctis-changed-secret" if MODE == "patched" else "myJWT4Gr4v1t33_S3cr3t"


def valid(token):
    head, _, sig = token.rpartition(".")
    mac = hmac.new(SECRET.encode(), head.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode() == sig


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        ok = auth.startswith("Bearer ") and (MODE == "acceptall" or valid(auth[7:]))
        if self.path != "/management/organizations/DEFAULT/user/tasks":
            self._send(404, "")
        elif ok:
            self._send(200, '{"data": [], "page": {"total_elements": 0}}', [("Content-Type", "application/json")])
        else:
            realm = "Other API" if MODE == "other" else "Gravitee.io Management API"
            self._send(401, "", [("WWW-Authenticate", 'Basic realm="%s"' % realm)])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
