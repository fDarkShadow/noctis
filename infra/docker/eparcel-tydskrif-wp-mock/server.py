#!/usr/bin/env python3
# Mock of the WordPress plugins and theme of CVE-2024-54240 (ep), -54249 (ao), -54257 (ty, tydskrif theme),
# -54264 (us) and -54265 (bs). MOCK_PRODUCT picks one. MOCK_MODE: vuln, patched, other (another product's
# version file), and for the theme escaped (affected release, search words escaped), noreadme (search flaw
# present, style.css blocked), for Shortcodes Creator oldtitle (1.9.7 under its earlier name), for Barcode Scanner numeric (1.5.2, numeric Stable tag), echo (page printing the query raw, theme absent).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "ty")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

PRODUCTS = {
    # key: (kind, slug, affected version file, later version file, other product's version file)
    "ep": ('plugins', 'blaze-online-eparcel-for-woocommerce',
           '=== Blaze Online eParcel for WooCommerce ===\nStable tag: 1.2.10\n\n== Changelog ==\n\n= Version 1.3.3 - 21 July 2020 Release =\n\n* Change\n\n= Version 1.2.23 - 30 Jul 2019 Release =\n\n* Change\n',
           '=== Blaze Online eParcel for WooCommerce ===\nStable tag: 1.2.10\n\n== Changelog ==\n\n= Version 1.3.4 - 21 July 2020 Release =\n\n* Change\n\n= Version 1.2.23 - 30 Jul 2019 Release =\n\n* Change\n',
           '=== Some Other Plugin ===\nStable tag: 1.2.10\n\n== Changelog ==\n\n= Version 1.3.3 - 21 July 2020 Release =\n\n* Change\n\n= Version 1.2.23 - 30 Jul 2019 Release =\n\n* Change\n'),
    "ao": ('plugins', 'advanced-options-editor',
           '=== Advanced Options Editor ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n* Change\n',
           '=== Advanced Options Editor ===\nStable tag: 1.1\n\n== Changelog ==\n\n= 1.1 =\n* Change\n',
           '=== Some Other Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n* Change\n'),
    "ty": ('themes', 'tydskrif',
           '/*\nTheme Name: Tydskrif\nVersion: 1.1.3\n*/\n',
           '/*\nTheme Name: Tydskrif\nVersion: 1.1.4\n*/\n',
           '/*\nTheme Name: Some Other Theme\nVersion: 1.1.3\n*/\n'),
    "us": ('plugins', 'ultimate-shortcodes-creator',
           '=== Shortcodes Blocks Creator Ultimate ===\nStable tag: 4.3\n\n== Changelog ==\n\n= 2.2.0 =\n* Change\n\n= 2.1 =\n* Change\n',
           '=== Shortcodes Blocks Creator Ultimate ===\nStable tag: 4.3\n\n== Changelog ==\n\n= 2.2.1 =\n* Change\n\n= 2.1 =\n* Change\n',
           '=== Some Other Plugin ===\nStable tag: 4.3\n\n== Changelog ==\n\n= 2.2.0 =\n* Change\n\n= 2.1 =\n* Change\n'),
    "bs": ("plugins", "barcode-scanner-lite-pos-to-manage-products-inventory-and-orders",
           '=== Barcode Scanner and Inventory manager. POS (Point of Sale) - scan barcodes & create orders with barcode reader. ===\nStable tag: trunk\n\n== Changelog ==\n\n= 1.1.4 =\n* Change\n',
           '=== Barcode Scanner and Inventory manager. POS (Point of Sale) - scan barcodes & create orders with barcode reader. ===\nStable tag: trunk\n\n== Changelog ==\n\n= 1.1.4 =\n* Change\n',
           '=== Some Other Plugin ===\nStable tag: trunk\n\n== Changelog ==\n\n= 1.1.4 =\n* Change\n'),
}
KIND, SLUG, VULN_FILE, FIXED_FILE, OTHER_FILE = PRODUCTS[PRODUCT]
# Barcode Scanner releases 1.6.x say "Stable tag: trunk"; only their script file names carry the release.
BS_ASSETS = {"vuln": "index-business-1.6.6-1732283303379.js", "patched": "index-business-1.6.7-1733320838652.js",
             "other": "index-business-1.6.6-1732283303379.js"}
OLD_README = '=== Simple Inventory Management - just scan barcode to manage products and orders. For WooCommerce ===\nStable tag: 1.5.2\n\n== Changelog ==\n\n= 1.1.4 =\n* Change\n'
VERSION_FILE = f"/wp-content/{KIND}/{SLUG}/" + ("style.css" if KIND == "themes" else "readme.txt")


def search_page(words):
    if MODE in ("escaped", "patched"):
        words = html.escape(words)
    heading = f"<h2>Nothing Found For &ldquo;{words}&rdquo;</h2>"
    if MODE == "echo":
        return f"<html><body>{heading}</body></html>"
    slug = "some-other" if MODE == "other" else SLUG
    return (f"<html><head><link rel='stylesheet' href='{PREFIX}/wp-content/{KIND}/{slug}/style.css'></head>"
            f"<body>{heading}</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path = unquote(url.path)
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if PRODUCT == "bs" and MODE == "numeric" and path == VERSION_FILE:
            return self._send(200, OLD_README, "text/plain")
        if PRODUCT == "us" and MODE == "oldtitle" and path == VERSION_FILE:
            return self._send(200, "=== Shortcodes Creator Ultimate ===\nStable tag: 4.3\n\n== Changelog ==\n\n= 1.9.7 =\n* Change\n", "text/plain")
        if path == VERSION_FILE and MODE not in ("noreadme", "echo"):
            body = {"other": OTHER_FILE, "patched": FIXED_FILE}.get(MODE, VULN_FILE)
            return self._send(200, body, "text/plain")
        if PRODUCT == "bs" and path == f"/wp-content/plugins/{SLUG}/assets/js/{BS_ASSETS.get(MODE)}":
            return self._send(200, 'jQuery("#barcode-scanner-preloader").remove();', "application/javascript")
        query = parse_qs(url.query)
        if path == "/" and "s" in query and KIND == "themes":
            return self._send(200, search_page(query["s"][0]))
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
