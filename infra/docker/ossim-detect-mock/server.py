#!/usr/bin/env python3
"""AlienVault OSSIM / USM login page mock (no CVE).

OSSIMD_MODE
  vuln     /ossim/session/login.php answers the OSSIM login page
  usm      /session/login.php answers the USM login page (install in the web root)
  patched  both paths answer 404
  partial  200 login page with an unrelated title (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("OSSIMD_MODE", "patched")
OSSIM = "<html>\n<head>\n<title> AlienVault - Open Source SIM </title>\n</head><body>login</body></html>"
USM = "<html>\n<head>\n<title>AlienVault USM</title>\n</head><body>login</body></html>"
OTHER = "<html><head><title>Sign in</title></head><body>login</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "vuln" and path == "/ossim/session/login.php":
            return self._send(200, OSSIM)
        if MODE == "usm" and path == "/session/login.php":
            return self._send(200, USM)
        if MODE == "partial" and path in ("/ossim/session/login.php", "/session/login.php"):
            return self._send(200, OTHER)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
