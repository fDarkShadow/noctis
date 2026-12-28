#!/usr/bin/env python3
"""readme.txt / style.css of WordPress extensions (static pages only).

L_PRODUCT: quick-contact-form | wc-myparcel-belgium | redi-restaurant-reservation | contest-gallery | upstore
L_MODE:    vuln (last affected release) | patched (first fixed release)
L_VARIANT: "" | other (same path, another product)
L_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# slug -> (name, last affected release, first fixed release, is a theme)
PRODUCTS = {
    "quick-contact-form": ("Quick Contact Form", "8.2.1", "8.2.2", False),
    "wc-myparcel-belgium": ("WC MyParcel Belgium", "4.5.5-beta", "4.5.6", False),
    "redi-restaurant-reservation": ("ReDi Restaurant Reservation", "24.1209", "25.0513", False),
    "contest-gallery": ("Contest Gallery", "26.0.6", "26.0.7", False),
    "upstore": ("UpStore", "1.7.0", "1.7.1", True),
}
SLUG = os.environ.get("L_PRODUCT", "contest-gallery")
NAME, LAST, FIXED, THEME = PRODUCTS[SLUG]
VERSION = LAST if os.environ.get("L_MODE", "patched") == "vuln" else FIXED
if os.environ.get("L_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
if THEME:
    FILE = "/wp-content/themes/%s/style.css" % SLUG
    BODY = "/*\n  Theme Name: %s\n  Author: Example\n  Version: %s\n*/\n" % (NAME, VERSION)
    TYPE = "text/css"
else:
    FILE = "/wp-content/plugins/%s/readme.txt" % SLUG
    BODY = "=== %s ===\nTested up to: 6.8\nStable tag: %s\n\n== Description ==\n%s for WordPress.\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (NAME, VERSION, NAME, VERSION)
    TYPE = "text/plain"
PATH = os.environ.get("L_PREFIX", "") + FILE


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == PATH
        body = (BODY if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", TYPE if found else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
