#!/usr/bin/env python3
"""Express app behind @acastellon/auth validateToken() (CVE-2026-58399). vuln =
< 2.3.0 (service-brother bypass when Host starts with HOSTNAME_MOCK), patched =
2.3.0, other = an unrelated JWT app with the same 401 text."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ACASTELLON_MODE", "patched")

HOSTNAME = os.environ.get("HOSTNAME_MOCK", "localhost")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def do_GET(self):
        bypass = (MODE == "vuln" and self.headers.get("auth-user") == "service-brother"
                  and self.headers.get("Host", "").startswith(HOSTNAME))
        code = 200 if bypass else 401
        data = b'{"ok":true}' if bypass else b'{"auth":false,"message":"No token provided."}'
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
