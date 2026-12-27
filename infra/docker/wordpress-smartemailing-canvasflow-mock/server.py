#!/usr/bin/env python3
"""WordPress mock: readme.txt and home-page assets of SmartEmailing, Ebook Store, Canvasflow, SEMA API and
Infility Global.

PRODUCT picks the plugin. MOCK_MODE: vuln, patched, noreadme (vulnerable, readme.txt blocked) or absent
(WordPress without the plugin).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

# slug, readme of the last affected release, readme of a fixed release
PRODUCTS = {
    "smartemailing": ("smartemailing",
                      "=== SmartEmailing.cz ===\nStable Tag: 2.2.0\n",
                      "=== SmartEmailing ===\nStable Tag: 2.2.6\n"),
    "ebookstore": ("ebook-store",
                   "=== Ebook Store  ===\nStable tag: 5.8002\n",
                   "=== Ebook Store  ===\nStable tag: 5.8007\n"),
    "canvasflow": ("canvasflow",
                   "=== Canvasflow for WordPress ===\nStable tag: stable\n\n== Changelog ==\n\n= 1.5.5 =\n* fixes\n\n= 1.5.4 =\n* fixes\n",
                   "=== Canvasflow for WordPress ===\nStable tag: stable\n\n== Changelog ==\n\n= 1.5.6 =\n* fixes\n\n= 1.5.5 =\n* fixes\n"),
    "semaapi": ("sema-api",
                "=== SEMA API ===\nStable tag: 5.24\n\n== Changelog ==\n\nVersion 5.27\n* fixes\n\nVersion 5.26\n* fixes\n",
                "=== SEMA API ===\nStable tag: 5.24\n\n== Changelog ==\n\nVersion 5.30\n* fixes\n\nVersion 5.27\n* fixes\n"),
    # The readme lags behind the plugin, and the fixed release kept the 2.9.8 asset version.
    "infility": ("infility-global",
                 "=== Infility Global ===\nStable tag: 1.9.1\n",
                 "=== Infility Global ===\nStable tag: 2.9.9\n"),
}

MODE = os.environ.get("MOCK_MODE") or os.environ.get("WP_MODE", "patched")
PRODUCT = os.environ.get("PRODUCT", "smartemailing")
SLUG, VULN_README, FIXED_README = PRODUCTS[PRODUCT]
README = FIXED_README if MODE == "patched" else VULN_README
HOME = "<html><head></head><body>Blog</body></html>"
if PRODUCT == "infility" and MODE != "absent":
    HOME = HOME.replace("<head>", "<head><link rel='stylesheet' href='/wp-content/plugins/infility-global/css/infility_global.css?ver=6.4.3'>"
                        "<script src='/wp-content/plugins/infility-global/js/global.js?ver=2.9.8'></script>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/%s/readme.txt" % SLUG and MODE not in ("absent", "noreadme"):
            self._send(200, README, "text/plain")
        elif path == "/":
            self._send(200, HOME)
        else:
            self._send(404, "<html><body>Page not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
