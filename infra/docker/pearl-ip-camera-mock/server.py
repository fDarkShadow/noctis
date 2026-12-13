#!/usr/bin/env python3
"""Pearl IP camera default-credentials mock — GET /information.htm behind HTTP Basic.

PEARL_MODE:
  vuln     admin:admin is accepted (settings page), other logins answer 401
  patched  every login is refused (401)
  always   honeypot: no authentication, every request returns the settings page (must stay clean)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PEARL_MODE", "patched")
PAGE = "<html><script>var onloadFun=1;</script><a href=\"x?General.Network.PPPoE.Enabled&group=1\">General.Network.PPPoE.Enable</a></html>"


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

    def _cred(self):
        a = self.headers.get("Authorization", "")
        if not a.startswith("Basic "):
            return None
        try:
            return base64.b64decode(a[6:]).decode()
        except Exception:
            return None

    def do_GET(self):
        if self.path != "/information.htm":
            return self._send(404, "Not found")
        if MODE == "always" or (MODE == "vuln" and self._cred() == "admin:admin"):
            return self._send(200, PAGE)
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="Camera"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
