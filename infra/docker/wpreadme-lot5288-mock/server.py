#!/usr/bin/env python3
"""WordPress readme.txt mock. MOCK_PRODUCT picks the plugin, MOCK_VARIANT an edge case."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")

PRODUCTS = {
    "afift": {
        "path": "/wp-content/plugins/auto-featured-image-from-title/readme.txt",
        "vuln": "=== Auto Featured Image from Title ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 2.3\n\nA plugin.\n\n== Changelog ==\n\n= 2.3 =\n* Options\n",
        "patched": "=== Auto Featured Image from Title ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 2.4\n\nA plugin.\n\n== Changelog ==\n\n= 2.4 =\n* Compatibility\n\n= 2.3 =\n* Options\n",
        "other": "=== Auto Featured Image ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 1.0\n\nA plugin.\n\n== Changelog ==\n\n"
    },
    "clover": {
        "path": "/wp-content/plugins/clover-online-orders/readme.txt",
        "vuln": "=== Smart Online Order for Clover ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 1.5.7\n\nA plugin.\n\n== Changelog ==\n\n= 1.5.7 =\n* Fix\n",
        "patched": "=== Smart Online Order for Clover ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 1.5.8\n\nA plugin.\n\n== Changelog ==\n\n= 1.5.8 =\n* Fix\n",
        "other": "=== Online Ordering for Square ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 1.0\n\nA plugin.\n\n== Changelog ==\n\n"
    },
    "euvat": {
        "path": "/wp-content/plugins/eu-vat-for-woocommerce/readme.txt",
        "vuln": "=== EU/UK VAT Manager for WooCommerce ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 2.12.13\n\nA plugin.\n\n== Changelog ==\n\n= 2.12.13 - 23/09/2024 =\n* Add\n",
        "patched": "=== EU/UK VAT Manager for WooCommerce ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 2.12.14\n\nA plugin.\n\n== Changelog ==\n\n= 2.12.14 - 26/09/2024 =\n* Fix\n",
        "other": "=== WooCommerce EU VAT Number ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 1.0\n\nA plugin.\n\n== Changelog ==\n\n"
    },
    "sswfb": {
        "path": "/wp-content/plugins/social-share-with-floating-bar/readme.txt",
        "vuln": "=== Social Share With Floating Bar ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 1.0.3\n\nA plugin.\n\n== Changelog ==\n\n= 1.0.3 =\n* Fix\n",
        "patched": "=== Social Share With Floating Bar ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 1.0.4\n\nA plugin.\n\n== Changelog ==\n\n= 1.0.4 =\n* Fix\n",
        "other": "=== Social Share Buttons ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 1.0\n\nA plugin.\n\n== Changelog ==\n\n"
    },
    "stc": {
        "path": "/wp-content/plugins/subscribe-to-comments/readme.txt",
        "vuln": "=== Subscribe to Comments ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 2.1.2\n\nA plugin.\n\n== Changelog ==\n\n",
        "patched": "=== Subscribe to Comments ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 2.3.1\n\nA plugin.\n\n== Changelog ==\n\n",
        "other": "=== Subscribe to Comments Reloaded ===\nContributors: someone\nRequires at least: 5.0\nStable tag: 2.0\n\nA plugin.\n\n== Changelog ==\n\n",
        "legacy": "=== Subscribe to Comments ===\nContributors: markjaquith\nStable tag: trunk\n\nA plugin.\n"
    }
}
PRODUCT = PRODUCTS[os.environ.get("MOCK_PRODUCT", "afift")]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VARIANT == "catchall":
            self._send(200, "<html><body>Welcome, Stable tag: 1.0</body></html>", "text/html")
        elif self.path == PRODUCT["path"]:
            self._send(200, PRODUCT[VARIANT or MODE])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
