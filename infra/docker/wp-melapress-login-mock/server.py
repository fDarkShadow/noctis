#!/usr/bin/env python3
"""Melapress Login Security readme.txt. VERSION overrides the release, PREFIX installs WordPress in a folder,
NAME serves the readme of another plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("VERSION") or ("2.1.1" if os.environ.get("MODE") == "vuln" else "2.2.0")
PREFIX = os.environ.get("PREFIX", "")
NAME = os.environ.get("NAME", "Melapress Login Security")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, body = 404, b"Not found"
        if self.path == PREFIX + "/wp-content/plugins/melapress-login-security/readme.txt":
            code, body = 200, f"=== {NAME} ===\r\nStable tag: {VERSION}\r\n".encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
