#!/usr/bin/env python3
# Mock of the WordPress plugin readmes of CVE-2024-8793 (Store Exporter), -8797 (WP Booking System),
# -8799 (Custom Banners) and -8800 (RabbitLoader). MOCK_PRODUCT picks one.
# MOCK_MODE: vuln, patched, other (another product's readme under the same path), oldtitle (affected release
# under the readme title early releases used: RabbitLoader was "Rabbit Loader").
# Custom Banners has no fixed release: its "patched" version is made up.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "se")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

PRODUCTS = {
    # key: (slug, readme title, last affected version, later version)
    "se": ("woocommerce-exporter", "Store Exporter for WooCommerce – Export Products, Export Orders, Export Subscriptions, and More", "2.7.2.1", "2.7.3"),
    "bs": ("wp-booking-system", "WP Booking System - Booking Calendar", "2.0.19.8", "2.0.19.9"),
    "cb": ("custom-banners", "Custom Banners", "3.3", "3.3.1"),
    "rl": ("rabbit-loader", "RabbitLoader – Website Speed Optimization", "2.21.0", "2.21.1"),
}
SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = VULN_VERSION if MODE in ("vuln", "oldtitle") else FIXED_VERSION
if MODE == "oldtitle":
    TITLE, VERSION = "Rabbit Loader", "2.11.0"
README = f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt"


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 0.1\n\n== Changelog ==\n\n= 0.1 =\n* First release\n"
    return f"=== {TITLE} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Changes\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if path == README:
            code, body = 200, readme()
        elif path == "/":
            code, body = 200, "Home"
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
