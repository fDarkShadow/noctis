#!/usr/bin/env python3
"""Mock for the lot 5342 feeds (Sparkling, Honeypot for WP Comment, Bit Form, NEX-Forms, Gift Vouchers).

LOT_PRODUCT: sparkling | honeypot | bitform | nexforms | gift.
LOT_MODE: vuln | patched | other (the same paths serve another product).
LOT_PREFIX: folder WordPress is installed in.
LOT_VERSION: release announced by the readme.
LOT_LISTING: "1" makes the server list the upload folders.
LOT_THEME_INACTIVE: "1" installs the theme without the home page loading it.
LOT_AJAX (gift): absent (action not registered) | mute (empty reply) | catchall (every action answers alike).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCTS = {
    "honeypot": ("honeypot-for-wp-comment", "Honeypot for WP Comment", "2.2.3", "2.2.4"),
    "bitform": ("bit-form", "Contact Form by Bit Form: Multi Step Form builder", "2.17.5", "2.17.6"),
    "nexforms": ("nex-forms-express-wp-form-builder", "NEX-Forms - Ultimate Form Builder", "8.8.1", "8.8.2"),
    "gift": ("gift-voucher", "Gift Cards (Gift Vouchers and Packages) (WooCommerce Supported)", "4.4.7", "4.5.0"),
}
PRODUCT = os.environ.get("LOT_PRODUCT", "")
MODE = os.environ.get("LOT_MODE") or os.environ.get("LOT_DEFAULT", "patched")
PREFIX = os.environ.get("LOT_PREFIX", "")
LISTING = os.environ.get("LOT_LISTING") == "1"
INACTIVE = os.environ.get("LOT_THEME_INACTIVE") == "1"
AJAX = os.environ.get("LOT_AJAX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _index(self, path):
        self._send(200, "<html><head><title>Index of " + path.rstrip("/") + "</title></head><body>"
                   "<a href=\"7/\">7/</a></body></html>", "text/html")

    def do_GET(self):
        path = urlsplit(self.path).path
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if PRODUCT == "sparkling":
            return self._theme(path)
        slug, title, last, fixed = PRODUCTS.get(PRODUCT, ("", "", "", ""))
        if LISTING and path in ("/wp-content/uploads/", "/wp-content/uploads/bitforms/uploads/2/"):
            return self._index(PREFIX + path)
        if path != "/wp-content/plugins/" + slug + "/readme.txt":
            return self._send(404, "Not found")
        if MODE == "other":
            title = "Some Other Plugin"
        version = os.environ.get("LOT_VERSION") or (fixed if MODE == "patched" else last)
        self._send(200, "\ufeff=== " + title + " ===\nStable tag: " + version + "\n\n== Description ==\n")

    def _theme(self, path):
        if path == "/":
            theme = "twentytwentyfour" if INACTIVE else "sparkling"
            return self._send(200, "<html><head><link rel=\"stylesheet\" href=\"/wp-content/themes/" + theme
                              + "/style.css\"></head><body></body></html>", "text/html")
        if path != "/wp-content/themes/sparkling/style.css":
            return self._send(404, "Not found")
        name = "Some Other Theme" if MODE == "other" else "Sparkling"
        version = "2.4.10" if MODE == "patched" else "2.4.9"
        self._send(200, "/*\nTheme Name: " + name + "\nVersion: " + version + "\n*/\n", "text/css")

    def do_POST(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if PRODUCT != "gift" or path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        action = form.get("action", [""])[0]
        invalid = '{"success":false,"data":"Invalid data"}'
        if AJAX == "catchall":
            return self._send(200, invalid, "application/json")
        if action != "update_voucher_date" or AJAX == "absent" or MODE == "other":
            return self._send(400, "0", "text/html")
        if AJAX == "mute":
            return self._send(200, "", "text/html")
        if MODE == "patched":
            return self._send(403, "-1", "text/html")
        self._send(200, invalid, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
