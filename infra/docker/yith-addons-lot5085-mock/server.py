#!/usr/bin/env python3
# Mock of five WordPress plugins with cross-site scripting flaws found by their version: YITH WooCommerce Product
# Add-Ons (CVE-2024-47367), Social Auto Poster (CVE-2024-47369), WPCOM Member (CVE-2024-47378), Web Directory Free
# (CVE-2024-47379) and WP-Lister Lite for eBay (CVE-2024-47380). MOCK_PRODUCT picks one. MOCK_MODE: vuln, patched,
# other (another plugin's readme), catchall (every path answers the same page), and for Social Auto Poster: asset
# (no readme, version on its own asset), libs (only bundled libraries), corever (asset carrying WordPress's version).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "yith")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

PLUGINS = {
    "yith": ("yith-woocommerce-product-add-ons", "YITH WooCommerce Product Add-Ons", "4.13.0", "4.13.1"),
    "sap": ("social-auto-poster", "Social Auto Poster", "5.3.15", "5.3.16"),
    "wpcom": ("wpcom-member", "WPCOM Member", "1.5.4", "1.5.4.1"),
    "wdf": ("web-directory-free", "Web Directory Free", "1.7.3", "1.7.4"),
    "wplister": ("wp-lister-for-ebay", "WP-Lister Lite for eBay", "3.6.3", "3.6.5"),
}
SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PLUGINS[PRODUCT]
VERSION = FIXED_VERSION if MODE == "patched" else VULN_VERSION


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n* First release\n"
    return f"=== {TITLE} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Changes\n"


def home():
    base = f"{PREFIX}/wp-content/plugins/{SLUG}"
    asset = ""
    if MODE == "asset":
        asset = f"<link rel='stylesheet' href='{base}/includes/css/style-public.css?ver={VERSION}'>"
    elif MODE == "libs":
        asset = f"<script src='{base}/includes/js/select2/select2.min.js?ver=4.0.13'></script>"
    elif MODE == "corever":
        asset = (f"<script src='{PREFIX}/wp-includes/js/wp-embed.min.js?ver=5.2.1'></script>"
                 f"<link rel='stylesheet' href='{base}/includes/css/style-public.css?ver=5.2.1'>")
    return f"<!DOCTYPE html><html><head><title>Home</title>{asset}</head><body><p>Home</p></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, home())
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if path == f"/wp-content/plugins/{SLUG}/readme.txt" and MODE not in ("asset", "libs", "corever"):
            return self._send(200, readme(), "text/plain")
        if path == "/":
            return self._send(200, home())
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
