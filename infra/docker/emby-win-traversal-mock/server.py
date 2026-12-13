#!/usr/bin/env python3
"""Emby (Windows) mock — /emby/swagger-ui/..\\..\\windows\\win.ini directory traversal.

EMBYW_MODE:
  vuln     a backslash traversal to windows\\win.ini returns the win.ini content, other files a 404
  patched  every swagger-ui path with a traversal is refused (404)
  always   any request returns win.ini content (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EMBYW_MODE", "patched")
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if MODE == "always":
            return self._send(200, WININI)
        if MODE == "vuln" and p.startswith("/emby/swagger-ui/") and "..\\" in p and p.endswith("windows\\win.ini"):
            return self._send(200, WININI)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
