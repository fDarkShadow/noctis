#!/usr/bin/env python3
"""Mock of the IBM Verify Access reverse proxy banner (CVE-2026-78401, -78406).

WEBSEAL_MODE: vuln (10.0.9.2), patched (10.0.9.4), other (another web server).
WEBSEAL_VERSION overrides the announced release."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WEBSEAL_MODE", "patched")
VERSION = os.environ.get("WEBSEAL_VERSION") or ("10.0.9.2" if MODE == "vuln" else "10.0.9.4")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "nginx/1.26.0" if MODE == "other" else "WebSEAL/" + VERSION

    def do_GET(self):
        body = b"<html><body>Login</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
