#!/usr/bin/env python3
"""WordPress wpc-product-options mock: vuln, patched (fixed release) or other (no plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPCPO_MODE", "patched")
DIR = os.environ.get("WPCPO_DIR", "")
FILE = "/wp-content/plugins/wpc-product-options/readme.txt"
VERSION = "3.2.2" if MODE == "patched" else "3.2.1"
README = "=== WPC Product Options for WooCommerce ===\nContributors: mock\nRequires at least: 5.0\nStable tag: " + VERSION + "\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE != "other" and path == DIR + FILE:
            self._send(200, README)
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
