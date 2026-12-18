#!/usr/bin/env python3
"""LIVE555 Streaming Media Server web interface detection mock (no CVE).

GET any path; only the Server response header differs.

LIVE555_MODE
  vuln     Server: LIVE555 Streaming Media v2018.08.28
  patched  Server: nginx
  echo     Server: LIVE555-like Media (look-alike, must not be reported)
  partial  no Server header
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LIVE555_MODE", "patched")
SERVER = {"vuln": "LIVE555 Streaming Media v2018.08.28", "echo": "LIVE555-like Media", "patched": "nginx"}.get(MODE)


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
