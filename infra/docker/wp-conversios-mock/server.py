#!/usr/bin/env python3
"""Conversios - Google Analytics 4 (GA4) readme mock. MOCK_MODE: vuln (6.9.1), patched (7.0.0), other, old, track (earlier plugin names)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


def readme():
    name = "Conversios - Google Analytics 4 (GA4)"
    version = "6.9.1" if MODE != "patched" else "7.0.0"
    if MODE == "other":
        name = "Some Other Plugin"
    if MODE == "old":
        name, version = "Enhanced Ecommerce Google Analytics Plugin for WooCommerce", "4.0.0"
    if MODE == "track":
        name, version = "Track Google Analytics 4, Facebook Pixel & Conversions API via Google Tag Manager for WooCommerce", "6.5.0"
    return "=== %s ===\r\nContributors: mock\r\nStable tag: %s\r\n" % (name, version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == "/wp-content/plugins/enhanced-e-commerce-for-woocommerce-store/readme.txt"
        body = (readme() if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
