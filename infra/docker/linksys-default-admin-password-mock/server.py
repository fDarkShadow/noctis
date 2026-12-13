#!/usr/bin/env python3
"""Linksys web interface mock — HTTP Basic realm, empty user and password "admin".

LKSYS_MODE:
  vuln     ":admin" accepted, other credentials get 401
  patched  default password changed (401 for every login the scanner builds)
  always   any Authorization header is accepted (must stay clean)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LKSYS_MODE", "patched")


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
        auth = self.headers.get("Authorization", "")
        ok = False
        if auth.startswith("Basic "):
            if MODE == "always":
                ok = True
            elif MODE == "vuln":
                try:
                    ok = base64.b64decode(auth[6:]).decode() == ":admin"
                except Exception:
                    ok = False
        if ok:
            self._send(200, "<html><title>Linksys WRT54G</title></html>")
        else:
            self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="WRT54G"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
