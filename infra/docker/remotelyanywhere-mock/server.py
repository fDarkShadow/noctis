#!/usr/bin/env python3
"""RemotelyAnywhere web interface mock.

RA_MODE:
  vuln     every reply carries Server: RemotelyAnywhere
  patched  generic web server
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("RA_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "RemotelyAnywhere" if VULN else "nginx"

    def do_GET(self):
        body = b"<html><body>Login</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
