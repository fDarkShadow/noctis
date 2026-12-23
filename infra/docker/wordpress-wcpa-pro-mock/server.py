#!/usr/bin/env python3
"""Mock of a WordPress shop using WooCommerce Custom Product Addons Pro (CVE-2026-4001).
Modes: vuln (5.4.1), patched (5.4.2), inner (assets only on the product page), readme (no asset
version, readme served), libs (only bundled libraries are loaded), free (the free plugin's assets),
mixed (other versions listed before the plugin's own); WCPA_VERSION overrides the release."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WCPA_MODE", "patched")
VERSION = os.environ.get("WCPA_VERSION") or ("5.4.2" if MODE == "patched" else "5.4.1")
SLUG = "woo-custom-product-addons" if MODE == "free" else "woo-custom-product-addons-pro"
BASE = f"/wp-content/plugins/{SLUG}"
QUERY = "" if MODE == "readme" else "?ver=" + VERSION
ASSETS = (f"<link rel='stylesheet' href='{BASE}/assets/plugins/select2/select2.min.css?ver=4.0.13' />\n"
          f"<script src=\"{BASE}/assets/js/vendor/moment.min.js?ver=2.29.4\"></script>\n")
if MODE == "mixed":
    # an unlisted library, then an asset without a version (WordPress appends its own)
    ASSETS += ("<meta name=\"generator\" content=\"WordPress 6.7.1\" />\n"
               f"<script src=\"{BASE}/assets/js/color.js?ver=1.5.0\"></script>\n"
               f"<script src=\"{BASE}/assets/js/fields.js?ver=6.7.1\"></script>\n")
if MODE != "libs":
    ASSETS += (f"<link rel='stylesheet' href='{BASE}/assets/css/style.css{QUERY}' />\n"
               f"<script src=\"{BASE}/assets/js/front-end.js{QUERY}\"></script>\n")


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
        if path == "/":
            head = "" if MODE == "inner" else ASSETS
            self._send(200, f"<html><head>{head}</head><body><a href='/product/mug/'>Mug</a></body></html>")
        elif path == "/product/mug/":
            self._send(200, f"<html><head>{ASSETS}</head><body>Mug</body></html>")
        elif path == f"{BASE}/readme.txt" and MODE == "readme":
            self._send(200, f"=== Woocommerce Custom Product Addons Pro ===\nStable tag: {VERSION}\n", "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
