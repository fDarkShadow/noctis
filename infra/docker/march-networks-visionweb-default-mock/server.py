#!/usr/bin/env python3
"""March Networks VisionWEB default-credentials mock.

MARCH_VW_MODE:
  vuln     Basic admin with an empty password gets the setup script on /setup/interface.js
  patched  every Basic login is refused (401)
  echo     honeypot: the setup script is served to everyone
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MARCH_VW_MODE", "patched")
JS = "function FormFieldsToLoad(form, mode) {\n  return true;\n}\n"
DENIED = "<p>Authentication Error: Access Denied, Missing authorization details.</p>"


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

    def _authed(self):
        a = self.headers.get("Authorization", "")
        if not a.startswith("Basic "):
            return False
        try:
            return base64.b64decode(a[6:]).decode() == "admin:"
        except Exception:
            return False

    def do_GET(self):
        if self.path == "/setup/interface.js":
            if MODE == "echo" or (MODE == "vuln" and self._authed()):
                return self._send(200, JS)
            return self._send(401, DENIED, {"WWW-Authenticate": 'Basic realm="VisionWEB"'})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
