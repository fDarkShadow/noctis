#!/usr/bin/env python3
"""Strict-Transport-Security header detection mock (no CVE).

HSTD_MODE:
  vuln     Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  patched  no Strict-Transport-Security header
  zero     Strict-Transport-Security: max-age=0 (HSTS disabled, must stay clean)
  nomax    Strict-Transport-Security: includeSubDomains (no max-age, must stay clean)
  body     header name only in the body (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HSTD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html><body>Welcome</body></html>"
        if MODE == "body":
            body = b"<html><body>Strict-Transport-Security: max-age=31536000; includeSubDomains</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if MODE == "vuln":
            self.send_header("Strict-Transport-Security", 'max-age=31536000; includeSubDomains; preload')
        elif MODE == "zero":
            self.send_header("Strict-Transport-Security", "max-age=0")
        elif MODE == "nomax":
            self.send_header("Strict-Transport-Security", "includeSubDomains")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
