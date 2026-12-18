#!/usr/bin/env python3
"""Expect-CT header detection mock (no CVE).

ECT_MODE:
  vuln     Expect-CT: max-age=86400, enforce, report-uri=...
  patched  no Expect-CT header
  zero     Expect-CT: max-age=0 (disabled, must stay clean)
  nomax    Expect-CT: enforce (no max-age, must stay clean)
  body     header name only in the body (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ECT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html><body>Welcome</body></html>"
        if MODE == "body":
            body = b"<html><body>Expect-CT: max-age=86400, enforce</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if MODE == "vuln":
            self.send_header("Expect-CT", 'max-age=86400, enforce, report-uri="https://example.com/ct"')
        elif MODE == "zero":
            self.send_header("Expect-CT", "max-age=0")
        elif MODE == "nomax":
            self.send_header("Expect-CT", "enforce")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
