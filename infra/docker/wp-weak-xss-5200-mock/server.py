#!/usr/bin/env python3
"""Files read by the CVE-2024-10825, -10832, -10836, -10837 and -10850 version tests.

MOCK_PRODUCT: "hmwp", "posti", "flixita", "cma" or "rzp". Headers copied from the wordpress.org releases.
MOCK_MODE: "subdir" serves the product under /wordpress, "other" serves another product's file at the same path,
"trunk" serves an older Hide My WP Ghost readme ("Stable tag: trunk").
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LOT5200_MODE") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
KEY = os.environ.get("MOCK_PRODUCT", "hmwp")

# key: (path below wp-content, title, affected release, fixed release)
PRODUCTS = {
    "hmwp": ("plugins/hide-my-wp/readme.txt", "Hide My WP Ghost - Security & Firewall", "5.3.01", "5.3.02"),
    "posti": ("plugins/posti-shipping/readme.txt", "Posti Shipping", "3.10.3", "3.10.4"),
    "flixita": ("themes/flixita/style.css", "Flixita", "1.0.82", "1.0.83"),
    "cma": ("plugins/customize-my-account-for-woocommerce/readme.txt",
            "SysBasics Customize My Account for WooCommerce", "2.7.29", "2.7.30"),
    "rzp": ("plugins/razorpay-payment-button-elementor/readme.txt",
            "Razorpay Payment Button Elementor Plugin", "1.2.5", "1.2.6"),
}
FILE, TITLE, OLD, NEW = PRODUCTS[KEY]
VERSION = OLD if VULN else NEW
if MODE == "other":
    TITLE, VERSION = "Another Product", "1.0"
STABLE = "trunk" if KEY == "posti" else VERSION
if MODE == "trunk":
    TITLE, VERSION, STABLE = "Hide My WP Ghost - Security Plugin", "4.0.11", "trunk"

if KEY == "flixita":
    CONTENT = f"/*\nTheme Name: {TITLE}\nAuthor: Themes Daddy\nVersion: {VERSION}\nTested up to: 6.7\n*/\n"
else:
    CONTENT = f"=== {TITLE} ===\nStable tag: {STABLE}\n\n== Changelog ==\n\n= {VERSION} =\n* Release.\n"
PATH = ("/wordpress" if MODE == "subdir" else "") + "/wp-content/" + FILE


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, body = (200, CONTENT) if self.path == PATH else (404, "Not found")
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
