#!/usr/bin/env python3
"""WordPress with Cloudflare Image Resizing, readme only.

CFIR_MODE   vuln | patched  — announces 1.5.6 or 1.5.7
CFIR_TITLE  plugin title of the readme (another plugin for the product gate)"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CFIR_MODE", "patched")
TITLE = os.environ.get("CFIR_TITLE", "Cloudflare Image Resizing - Optimize & Accelerate Your Images")
VERSION = "1.5.6" if MODE == "vuln" else "1.5.7"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/cf-image-resizing/readme.txt":
            self._send(200, f"=== {TITLE} ===\nContributors: Mecanik\nStable tag: {VERSION}\n", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
