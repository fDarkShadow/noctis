#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

# vuln | patched | other | catchall | subdir
MODE = os.environ.get("M14033_MODE", "patched")
BASE = "/blog" if MODE == "subdir" else ""
README = BASE + "/wp-content/plugins/wc-support-system/readme.txt"
VERSION = "1.3.1" if MODE == "patched" else "1.3.0"
TITLE = "=== Another Plugin ===" if MODE == "other" else "=== ilGhera Support System for WooCommerce ==="


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self, method):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>", "text/html")
        if method == "GET" and url.path == README:
            return self._send(200, TITLE + "\nContributors: x\nStable tag: " + VERSION + "\n\nText.\n")
        self._send(404, "Not found")

    def do_GET(self): self.handle_any("GET")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.handle_any("POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
