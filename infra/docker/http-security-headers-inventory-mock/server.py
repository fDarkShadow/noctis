#!/usr/bin/env python3
"""HTTP security response headers inventory mock (no CVE).

GET /

HSH_MODE
  vuln     sends four security headers
  patched  sends none
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HSH_MODE", "patched")
HEADERS = [("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"), ("Content-Security-Policy", "default-src 'self'"), ("Referrer-Policy", "no-referrer")]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if MODE == "vuln":
            for k, v in HEADERS:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<html><body>ok</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
