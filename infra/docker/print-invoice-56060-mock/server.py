#!/usr/bin/env python3
"""Mock of the Print Invoice & Delivery Notes for WooCommerce readme (CVE-2026-56060).
Modes: vuln (7.1.1), patched (7.1.2), subdir (vuln under /blog), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PI56060_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "7.1.2" if MODE == "patched" else "7.1.1"
NAME = "Some Other Plugin" if MODE == "other" else "Print Invoice & Delivery Notes for WooCommerce"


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
        if self.path == PREFIX + "/wp-content/plugins/woocommerce-delivery-notes/readme.txt":
            self._send(200, f"=== {NAME} ===\nContributors: mock\nStable tag: {VERSION}\n\n== Description ==\n", "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
