#!/usr/bin/env python3
"""WordPress lot 85 targets: version files and the NOWPayments notification endpoint.

WP_PRODUCT: nowpayments | audrey | wishlist | epc | w3tc
WP_MODE:    vuln | patched
WP_VARIANT: "" | other (same paths, another product)
            | signed (nowpayments: 1.4.0 with a notification secret set)
            | version (nowpayments: notification endpoint not registered)
WP_VERSION: announced release, overrides the default of the mode
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product -> (version file, content, vulnerable version, fixed version)
PRODUCTS = {
    "nowpayments": ("/wp-content/plugins/nowpayments-for-woocommerce/README.md",
        '=== NOWPayments for WooCommerce - Crypto Payment Gateway ===\nStable tag: %s\n',
        "1.4.0", "1.4.1"),
    "audrey": ("/wp-content/themes/audrey/style.css",
        '/*\nTheme Name: Audrey\nAuthor: Example\nVersion: %s\n*/\n',
        "1.5", "1.6"),
    "wishlist": ("/wp-content/plugins/smart-wishlist-for-more-convert/readme.txt",
        '=== MoreConvert Wishlist for WooCommerce ===\nContributors: MoreConvert\nStable tag: %s\n',
        "1.9.19", "1.9.20"),
    "epc": ("/wp-content/plugins/ecommerce-product-catalog/readme.txt",
        '=== eCommerce Product Catalog Plugin for WordPress ===\nContributors: impleCode\nStable tag: %s\n',
        "3.5.4", "3.5.5"),
    "w3tc": ("/wp-content/plugins/w3-total-cache/readme.txt",
        '=== W3 Total Cache ===\nContributors: boldgrid\nStable tag: %s\n',
        "2.9.4", "2.10.0"),
}
PRODUCT = os.environ.get("WP_PRODUCT", "w3tc")
VULN = os.environ.get("WP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WP_VARIANT", "")
PATH, TEMPLATE, BAD, FIXED = PRODUCTS[PRODUCT]
# WP_VERSION overrides the announced release.
BAD = os.environ.get("WP_VERSION") or BAD
FIXED = os.environ.get("WP_VERSION") or FIXED


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?")[0] != PATH:
            return self._send(404, "Not found")
        body = TEMPLATE % (BAD if VULN else FIXED)
        if VARIANT == "other":
            body = "=== Another Product ===\nContributors: someone\nStable tag: %s\nTheme Name: Audrey Child\nVersion: %s\n" % (BAD, BAD)
        self._send(200, body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if PRODUCT != "nowpayments" or self.path != "/?wc-api=NPWC_Gateway" or VARIANT == "version":
            return self._send(404, "Not found")
        if VARIANT == "other":
            return self._send(200, "-1")
        if VARIANT == "signed":
            return self._send(401, "<p>Invalid signature</p>", "text/html")
        if not VULN:
            return self._send(503, "<p>IPN secret not configured</p>", "text/html")
        self._send(404, "<title>Not Found</title><p>Order not found</p>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
