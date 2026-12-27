#!/usr/bin/env python3
"""WordPress plugin files of the lot 5366 tests.

MODE: vuln or patched. PRODUCT: a key below, or "other" (another product's files under every address).
LEFTOVER=1: an export file (Easy Digital Downloads) or debug log (Product Feed PRO) is left in uploads.
CATCHALL=1: every address under uploads answers with a report. LIBS_ONLY=1: only bundled libraries are loaded.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LOT5366_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
LEFTOVER = os.environ.get("LEFTOVER", "") == "1"
CATCHALL = os.environ.get("CATCHALL", "") == "1"
LIBS_ONLY = os.environ.get("LIBS_ONLY", "") == "1"

# key -> (slug, readme title, vulnerable version, later version)
READMES = {
    "easy-digital-downloads": ("easy-digital-downloads",
        "Easy Digital Downloads – Sell Digital Files & Subscriptions", "3.2.11", "3.2.12"),
    "pdf-invoices": ("print-invoices-packing-slip-labels-for-woocommerce",
        "WooCommerce PDF Invoices, Packing Slips, Delivery Notes and Shipping Labels", "4.4.2", "4.4.3"),
    "woo-product-feed-pro": ("woo-product-feed-pro", "Product Feed PRO for WooCommerce", "13.3.1", "13.3.2"),
    "pepro-ultimate-invoice": ("pepro-ultimate-invoice", "PeproDev Ultimate Invoice", "1.7.4", "2.0.7"),
}
REPORT = "\nApril 2, 2024, 9:00 am\nArray\n(\n    [PHP] => 8.1\n    [Wordpress] => 6.4.3\n    [WooCommerce] => 8.6.1\n)\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        rng = self.headers.get("Range", "")
        if code == 200 and rng.startswith("bytes=0-"):
            code, data = 206, data[: int(rng[8:]) + 1]
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if CATCHALL and path.startswith("/wp-content/uploads/"):
            return self._send(200, REPORT, "text/csv")
        if PRODUCT == "other":
            if path.startswith("/wp-content/plugins/"):
                return self._send(200, "=== Another product ===\nStable tag: 1.0.0\n")
            if path == "/wp-content/uploads/woo-product-feed-pro/logs/debug.log":
                return self._send(200, REPORT)
            if path == "/wp-content/uploads/edd-orders.csv":
                return self._send(200, "ID\n", "text/csv")
        for key, (slug, title, old, new) in READMES.items():
            if PRODUCT == key and path == "/wp-content/plugins/%s/readme.txt" % slug:
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, old if VULN else new))
        if LEFTOVER and PRODUCT == "easy-digital-downloads" and path == "/wp-content/uploads/edd-customers.csv":
            return self._send(200, "ID,Name,Email\n", "text/csv")
        if LEFTOVER and PRODUCT == "woo-product-feed-pro" and path == "/wp-content/uploads/woo-product-feed-pro/logs/debug.log":
            return self._send(200, REPORT)
        if PRODUCT == "essential-grid" and path == "/":
            base = "http://site/wp-content/plugins/essential-grid/public/assets"
            html = "<script src='%s/js/jquery.themepunch.tools.min.js?ver=2.0.0'></script>\n" % base
            if not LIBS_ONLY:
                html += "<link href='%s/css/settings.css?ver=%s' rel='stylesheet'>\n" % (base, "3.1.1" if VULN else "3.1.2")
            return self._send(200, "<html><head>%s</head></html>" % html, "text/html")
        return self._send(404, "Not found")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
