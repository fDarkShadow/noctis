#!/usr/bin/env python3
"""ToolJet health endpoint (CVE-2026-151642 / CVE-2026-151643).

TOOLJET_MODE: vuln (4.0.10-ce-lts), patched (4.0.11-lts), other (another product with a version).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TOOLJET_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/api/health":
            return self._send(404, "Not found")
        version = {"vuln": "4.0.10-ce-lts", "patched": "4.0.11-ce-lts", "other": "2.3.1"}[MODE]
        headers = [] if MODE == "other" else [("X-Powered-By", "ToolJet")]
        self._send(200, f'{{"status":"healthy","version":"{version}"}}', "application/json", headers)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
