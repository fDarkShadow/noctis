#!/usr/bin/env python3
"""Edimax /FUNCTION_SCRIPT disclosure mock (no CVE).

EDIMAX_MODE:
  vuln     / answers 401 (Basic realm, "Default: admin/1234" hint); /FUNCTION_SCRIPT is served without auth.
  patched  /FUNCTION_SCRIPT requires authentication (401).
  nohint   /FUNCTION_SCRIPT is served but the 401 page lacks the default-credentials hint (feed stays silent).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EDIMAX_MODE", "patched")
SCRIPT = 'MODE_="Edimax BR-6228nS"\n_MODEL_="BR6228nS"\n_PLATFORM_="RTL8196C"\nWIRELESS_DRIVER_VERSION_="1229"\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _challenge(self):
        hint = "" if MODE == "nohint" else "Default: admin/1234"
        self._send(401, "<html><body>Unauthorized %s</body></html>" % hint, {"WWW-Authenticate": 'Basic realm="Default"'})

    def do_GET(self):
        if self.path == "/FUNCTION_SCRIPT" and MODE != "patched":
            self._send(200, SCRIPT)
        else:
            self._challenge()

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
