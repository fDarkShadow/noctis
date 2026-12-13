#!/usr/bin/env python3
"""TP-Link IP camera mock — /information.htm behind HTTP Basic auth.

TPCAM_MODE:
  vuln     admin/admin accepted, other passwords get 401
  patched  default passwords changed (401 for every login the scanner builds)
  always   the page is served to any request without checking credentials (must stay clean)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TPCAM_MODE", "patched")
PAGE = '<html><body><a href="x?General.Network.PPPoE.Enabled&group=1">PPPoE</a><script>var onloadFun = function(){};</script></body></html>'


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
        if self.path != "/information.htm":
            return self._send(404, "Not found")
        if MODE == "always":
            return self._send(200, PAGE)
        auth = self.headers.get("Authorization", "")
        ok = False
        if MODE == "vuln" and auth.startswith("Basic "):
            try:
                u, _, p = base64.b64decode(auth[6:]).decode().partition(":")
                ok = u == "admin" and p == "admin"
            except Exception:
                ok = False
        if ok:
            self._send(200, PAGE)
        else:
            self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="TP-Link IP Camera"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
