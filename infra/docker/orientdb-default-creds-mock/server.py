#!/usr/bin/env python3
"""OrientDB HTTP API default-credentials mock.

ORIENTDB_CREDS_MODE:
  vuln     /server accepts Basic admin:admin (and writer / reader pairs)
  patched  every Basic login is refused (401)
  echo     honeypot: /server answers 200 to everyone (the 401 baseline must discard it)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ORIENTDB_CREDS_MODE", "patched")
GOOD = {"admin:admin", "writer:writer", "reader:reader"}
INFO = '{"server":{"version":"2.2.22","buildNumber":"x"},"connections":[]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        a = self.headers.get("Authorization", "")
        if not a.startswith("Basic "):
            return False
        try:
            return base64.b64decode(a[6:]).decode() in GOOD
        except Exception:
            return False

    def do_GET(self):
        if self.path == "/server":
            if MODE == "echo" or (MODE == "vuln" and self._authed()):
                return self._send(200, INFO, {"Server": "OrientDB Server v2.2.22"})
            return self._send(401, "401 Unauthorized.", {"WWW-Authenticate": 'Basic realm="OrientDB Server"'})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
