#!/usr/bin/env python3
"""Thin web server mock (no CVE).

GET any path; only the Server response header differs.

THINDET_MODE
  vuln     Server: thin 1.8.2 codename Infinite Smoothie
  patched  Server: nginx
  echo     Server: thinner (look-alike, must not be reported)
  partial  no Server header
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("THINDET_MODE", "patched")
SERVER = {"vuln": "thin 1.8.2 codename Infinite Smoothie", "echo": "thinner", "patched": "nginx"}.get(MODE)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"Not found"
        self.send_response_only(404)
        if SERVER:
            self.send_header("Server", SERVER)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
