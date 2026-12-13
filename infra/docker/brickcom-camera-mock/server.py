#!/usr/bin/env python3
"""Brickcom camera mock — /user_management_config.html behind HTTP Basic auth.

BRICKCOM_MODE:
  vuln     admin/admin, viewer/viewer, rviewer/rviewer accepted, other passwords get 401
  patched  default passwords changed (401 for every login the scanner builds)
  always   the page is served to any request without checking credentials (must stay clean)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BRICKCOM_MODE", "patched")
PAGE = ('<html><head><title>User Management</title></head><body>Brickcom Corporation Camera Configuration Utility'
        '<input name="u1" value="admin"><script>var a="viewer"; var b="admin"; var c="rviewer";</script></body></html>')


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
        if self.path != "/user_management_config.html":
            return self._send(404, "Not found")
        if MODE == "always":
            return self._send(200, PAGE)
        auth = self.headers.get("Authorization", "")
        ok = False
        if MODE == "vuln" and auth.startswith("Basic "):
            try:
                u, _, p = base64.b64decode(auth[6:]).decode().partition(":")
                ok = u in ("admin", "viewer", "rviewer") and u == p
            except Exception:
                ok = False
        if ok:
            self._send(200, PAGE)
        else:
            self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="Brickcom"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
