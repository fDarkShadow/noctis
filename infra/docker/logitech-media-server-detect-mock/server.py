#!/usr/bin/env python3
"""Logitech Media Server (SqueezeCenter) web interface detected mock (no CVE).

LMSD_MODE
  vuln     every reply carries Server: Logitech Media Server (7.9.2 - 1234567)
  patched  replies carry an unrelated Server header
  partial  Server header names another product (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LMSD_MODE", "patched")
SERVER = {
    "vuln": "Logitech Media Server (7.9.2 - 1234567)",
    "partial": "Squeezebox Server (7.9.2)",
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
