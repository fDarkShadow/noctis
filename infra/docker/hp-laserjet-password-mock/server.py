#!/usr/bin/env python3
"""HP LaserJet embedded web server mock (HTTP 80 + HTTPS 443).

Env HPLJ_MODE: vuln = /password.html served without authentication; patched = 401.
HPLJ_FLAVOR: normal (default) | echo (every path answers the password page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("HPLJ_MODE", "patched") == "vuln"
FLAVOR = os.environ.get("HPLJ_FLAVOR", "normal")

CONFIG = ('<html><head><title>Password</title></head><body><p>Use the fields below to set or change the '
          'Administrator Password</p><form><input name="pw"></form></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if VULN and FLAVOR == "echo":
            self._send(200, CONFIG)
        elif path == "/password.html":
            if VULN:
                self._send(200, CONFIG)
            else:
                self._send(401, "Unauthorized", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
