#!/usr/bin/env python3
"""WordPress plugin readme mock. MOCK_PRODUCT: plugin slug. MOCK_MODE: vuln, patched, other.

Widget4Call was never fixed: its "patched" release is an invented later number."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
PRODUCT = os.environ.get("MOCK_PRODUCT", "sully")
# slug -> (readme title, last affected release, first unaffected release)
PLUGINS = {
    "sully": ("SULly", "4.3", "4.3.1"),
    "widget4call": ("Widget4Call", "1.1.0", "1.1.1"),
    "ultimate-classified-listings": ("Ultimate Classified Listings", "1.2", "1.3"),
    "enhanced-e-commerce-for-woocommerce-store": (
        "Conversios - Google Analytics 4 (GA4), Meta Pixel & more Via Google Tag Manager For WooCommerce", "7.1.0", "7.1.1"),
}


def readme():
    name, vulnerable, fixed = PLUGINS[PRODUCT]
    if MODE == "other":
        name = "Some Other Plugin"
    version = fixed if MODE == "patched" else vulnerable
    return "=== %s ===\r\nContributors: mock\r\nStable tag: %s\r\n" % (name, version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == "/wp-content/plugins/%s/readme.txt" % PRODUCT
        body = (readme() if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
