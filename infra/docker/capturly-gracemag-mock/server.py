#!/usr/bin/env python3
"""WordPress files read by the CVE-2025-32929, -39359, -39360, -39378 and -39379 tests.

PRODUCT: barcode, cww, gracemag, spreadsheet or capturly. MODE: vuln (last affected version) or patched.
PREFIX: subdirectory WordPress is installed in. OTHER: another product under the same path.
CATCHALL: (barcode) every script name is served.
OLD: (barcode, spreadsheet) readme of an early release, under the plugin's former title.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "capturly")
PREFIX = os.environ.get("PREFIX", "")
VULN = os.environ.get("MODE") == "vuln"
OTHER = os.environ.get("OTHER")
CATCHALL = os.environ.get("CATCHALL")
OLD = os.environ.get("OLD")

PLUGINS = {
    "barcode": ("embedding-barcodes-into-product-pages-and-orders",
                "Barcode Generator for WooCommerce - Show barcodes on products", "trunk", "trunk"),
    "spreadsheet": ("excel-like-price-change-for-woocommerce-and-wp-e-commerce-light",
                    "Spreadsheet Price Changer for WooCommerce and WP E-commerce - Light", "2.4.37", "2.4.38"),
    "capturly": ("capturly-optimize-your-website", "Capturly", "2.0.1", "2.0.2"),
}
THEMES = {
    "cww": ("cww-portfolio", "CWW Portfolio", "Code Work Web", "1.3.1", "1.3.2"),
    "gracemag": ("grace-mag", "Grace Mag", "everestthemes", "1.1.5", "1.1.6"),
}

SCRIPT = None
if PRODUCT in THEMES:
    slug, name, author, affected, fixed = THEMES[PRODUCT]
    domain = slug
    if OTHER:
        name, author, domain = "Bookstore", "Someone", "bookstore"
    PATH = f"{PREFIX}/wp-content/themes/{slug}/style.css"
    BODY = f"/*!\nTheme Name: {name}\nAuthor: {author}\nVersion: {affected if VULN else fixed}\nText Domain: {domain}\n*/\n"
    CTYPE = "text/css"
else:
    slug, name, affected, fixed = PLUGINS[PRODUCT]
    PATH = f"{PREFIX}/wp-content/plugins/{slug}/readme.txt"
    author = "someone"
    stable = affected if VULN else fixed
    if PRODUCT == "barcode" and not OTHER:
        author = "UkrSolution"
    if OLD:
        name = {"barcode": "Embed barcodes into products and orders",
                "spreadsheet": "Excel-Like Price Changer for WooCommerce and WP E-commerce - Light"}[PRODUCT]
        stable = "trunk" if PRODUCT == "barcode" else "5.9.3"
    BODY = f"=== {'Bookstore' if OTHER else name} ===\nContributors: {author}\nStable tag: {stable}\n"
    CTYPE = "text/plain"
    if PRODUCT == "barcode":
        build = "1.2.1-6c674c9d" if OLD else "2.0.4-gf536e91" if VULN else "2.0.5-g19904ff"
        SCRIPT = f"{PREFIX}/wp-content/plugins/{slug}/assets/js/index-{build}.js"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == PATH:
            self._send(200, BODY, CTYPE)
        elif SCRIPT and (path == SCRIPT or (CATCHALL and re.search(r"/assets/js/index-[^/]+\.js$", path))):
            self._send(200, "function a4bLoadScript() {}\n", "application/javascript")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
