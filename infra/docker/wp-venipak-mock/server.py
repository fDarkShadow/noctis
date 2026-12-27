#!/usr/bin/env python3
"""Shipping with Venipak for WooCommerce readme mock. MOCK_MODE: vuln (1.19.5), patched (1.19.6), other."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


def readme():
    name = "Shipping with Venipak for WooCommerce"
    version = "1.19.5" if MODE != "patched" else "1.19.6"
    if MODE == "other":
        name = "Some Other Plugin"
    return "=== %s ===\r\nContributors: mock\r\nStable tag: %s\r\n" % (name, version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == "/wp-content/plugins/wc-venipak-shipping/README.txt"
        body = (readme() if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
