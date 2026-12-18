#!/usr/bin/env python3
"""Jibble Web Server Server-header mock.

JWS_MODE:
  vuln     Server: JibbleWebServer/1.0
  patched  Server: JibbleWebServer/1.1
  other    Server: Apache/2.4 (mentions nothing about Jibble)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JWS_MODE", "patched")
SERVER = {"vuln": "JibbleWebServer/1.0", "patched": "JibbleWebServer/1.1", "other": "Apache/2.4"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER.get(MODE, SERVER["patched"])

    def do_GET(self):
        body = b"<html><body>Index</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
