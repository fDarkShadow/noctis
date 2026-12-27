#!/usr/bin/env python3
"""WordPress serving one plugin readme (MOCK_PRODUCT).

MOCK_MODE: vuln (last affected version), patched (next one), other (another plugin's readme
under the same path), oldtitle (a release with an older readme title), catchall (the same HTML page for every path).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

# slug: (readme file name, title, last affected version, first version outside the range)
PRODUCTS = {
    "razorpay-payment-button": ("readme.txt", "Razorpay Payment Button Plugin", "2.4.6", "2.4.7"),
    "guardgiant": ("README.txt", "WordPress Brute Force Protection - Stop Brute Force Attacks", "2.2.6", "2.2.7"),
    "fancy-gallery": ("readme.txt", "Gallery Manager", "1.6.58", "1.6.59"),
    "charitable": ("readme.txt", "Charitable - Donation Plugin for WordPress", "1.8.3", "1.8.3.1"),
    "advanced-form-integration": ("README.txt", "AFI - The Easiest Integration Plugin ", "1.92.0", "1.92.1"),
    "resads": ("readme.txt", "ResAds", "2.0.6", "2.0.7"),
    # No fixed release exists for the two plugins below: the patched version is a hypothetical next one.
    "seo-keywords": ("README.txt", "SEO Keywords", "1.1.5", "1.1.6"),
    "simple-e-commerce-shopping-cart": (
        "readme.txt", "Simple Ecommerce Shopping Cart Plugin- Sell products through Paypal", "3.1.2", "3.1.3"),
    "sikshya": (
        "readme.txt", "Learning Management System, eLearning, Course Builder, WordPress LMS Plugin - Sikshya LMS",
        "0.0.21", "0.0.22"),
}
PRODUCT = os.environ.get("MOCK_PRODUCT", "charitable")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        name, title, last, fixed = PRODUCTS[PRODUCT]
        if MODE == "catchall":
            self._send(200, "<html>Stable tag: %s</html>" % last, "text/html")
            return
        if urlsplit(self.path).path != "%s/wp-content/plugins/%s/%s" % (PREFIX, PRODUCT, name):
            self._send(404, "Not found")
            return
        if MODE == "other":
            title = "Another Plugin"
        version = fixed if MODE == "patched" else last
        # Gallery Manager ships "Stable tag: trunk": only the changelog gives the version.
        tag = "trunk" if PRODUCT == "fancy-gallery" else version
        # The SEO Keywords 1.1.5 package still says "Stable tag: 1.1.4".
        if PRODUCT == "seo-keywords" and version == "1.1.5":
            tag, version = "1.1.4", "1.0"
        # Releases before 3.1.2 of the cart have "WordPress" in their readme title.
        if MODE == "oldtitle":
            title, tag, version = "WordPress " + title, "3.1.1", "3.1.1"
        heading = "Donation Form & Fundraising Campaigns v" + version if PRODUCT == "charitable" else version
        self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release\n" % (title, tag, heading))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
