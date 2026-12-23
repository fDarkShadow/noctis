#!/usr/bin/env python3
"""Kong Gateway version-header mock for CVE-2026-14916.

KONG_MODE: vuln (Enterprise 3.14.0.11), patched (3.14.0.12), vuln315 (3.15.0.2), patched315 (3.15.0.3),
oss (open-source 3.9.1, no Enterprise plugins).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("KONG_MODE", "patched")
SERVER = {"vuln": "kong/3.14.0.11-enterprise-edition", "patched": "kong/3.14.0.12-enterprise-edition",
          "vuln315": "kong/3.15.0.2-enterprise-edition", "patched315": "kong/3.15.0.3-enterprise-edition",
          "oss": "kong/3.9.1"}[MODE]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return SERVER

    def do_GET(self):
        body = b'{"message":"no Route matched with those values"}'
        self.send_response(404)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
