#!/usr/bin/env python3
"""Intel Management Engine web interface detection mock (no CVE).

GET any path; only the Server response header differs.

INTELME_MODE
  vuln     Server: Intel(R) Con. Management Engine 11.8.50
  patched  Server: nginx
  echo     Server: Intel(R) Active Management Technology 9.5 (look-alike, must not be reported)
  partial  no Server header
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("INTELME_MODE", "patched")
SERVER = {"vuln": "Intel(R) Con. Management Engine 11.8.50", "echo": "Intel(R) Active Management Technology 9.5", "patched": "nginx"}.get(MODE)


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
