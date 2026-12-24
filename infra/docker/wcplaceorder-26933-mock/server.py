#!/usr/bin/env python3
"""Mock of a WordPress site with WC Place Order Without Payment (CVE-2025-26933). Modes: vuln (2.6.7), patched (2.6.8),
subdir (under /blog), other (another plugin's readme at every path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WPO26933_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "2.6.8" if MODE == "patched" else "2.6.7"
HEADER = "=== Place Order Without Payment for WooCommerce ===\nContributors: nitin247"
if MODE == "other":
    HEADER = "=== Another Plugin ===\nContributors: somebody"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        readme = PREFIX + "/wp-content/plugins/wc-place-order-without-payment/readme.txt"
        if path == readme or (MODE == "other" and path.endswith("/readme.txt")):
            self._send(200, f"{HEADER}\nRequires at least: 4.7\nStable tag: {VERSION}\n", "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
