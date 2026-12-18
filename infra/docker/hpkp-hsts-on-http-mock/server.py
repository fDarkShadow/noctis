#!/usr/bin/env python3
"""HPKP / HSTS / Expect-CT headers on plain HTTP mock.

HSTS_MODE:
  vuln     / sends Strict-Transport-Security + Expect-CT on every reply
  patched  / sends none of the three headers
  body     / sends none in the header block, but the header names appear in the body
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HSTS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html><body>hello</body></html>"
        if MODE == "body":
            body = b"<html><body>Strict-Transport-Security: max-age=1\nExpect-CT: max-age=1\nPublic-Key-Pins: x</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        if MODE == "vuln":
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            self.send_header("Expect-CT", "max-age=86400, enforce")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
