#!/usr/bin/env python3
"""OpenVPN Access Server web interface detected mock (no CVE).

OVAS_MODE
  vuln     every reply carries Server: OpenVPN-AS
  patched  replies carry an unrelated Server header
  partial  Server header names another product (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OVAS_MODE", "patched")
SERVER = {
    "vuln": "OpenVPN-AS",
    "partial": "Apache/2.4.58",
}.get(MODE, "nginx")


class Handler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def do_GET(self):
        body = b"Not found"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
