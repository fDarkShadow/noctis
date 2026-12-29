#!/usr/bin/env python3
"""Mock of a WordPress site for the version tests of lot 6265.

L6265_PRODUCT picks the product, L6265_MODE is vuln, patched, subdir (under /blog) or other (another product's file)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCTS = {
    "slogos": ("/wp-content/plugins/superlogoshowcase-wp/readme.txt", "Super Logos Showcase", "2.8", "2.9"),
    "hotel": ("/wp-content/plugins/hotel-listing/readme.txt", "Hotel Listing", "1.4.0", "1.4.2"),
    "arlo": ("/wp-content/themes/arlo/style.css", "Arlo", "6.0.3", "6.0.4"),
    "gt3": ("/wp-content/plugins/gt3-photo-video-gallery/readme.txt", "Photo Gallery - GT3 Image Gallery & Gutenberg Block Gallery", "2.7.7.26", "2.7.7.27"),
}

PRODUCT = os.environ.get("L6265_PRODUCT", "gt3")
MODE = os.environ.get("L6265_MODE", "patched")
PATH, TITLE, VULN, FIXED = PRODUCTS[PRODUCT]
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = FIXED if MODE == "patched" else VULN
if MODE == "other":
    TITLE, VERSION = "Some Other Product", "1.0"
if PATH.endswith("style.css"):
    BODY = f"/*\nTheme Name: {TITLE}\nVersion: {VERSION}\n*/\n"
else:
    BODY = f"=== {TITLE} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Release.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == PREFIX + PATH:
            self._send(200, BODY)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
