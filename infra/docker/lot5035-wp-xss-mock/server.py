#!/usr/bin/env python3
"""Readme files of the lot 5035 WordPress plugins.

MODE: vuln or patched. PRODUCT: a slug below, or "other" (another product's readme under every slug).
TAGGED_PACKAGE: serve the readme of the Specific Content For Mobile 0.1.9.5 package, which names 0.1.9.6.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LOT5035_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
TAGGED = os.environ.get("TAGGED_PACKAGE") == "1"

# slug -> (readme, vulnerable version, later version)
PRODUCTS = {
    "fs-license-manager": ("=== WooCommerce License Manager ===\nStable tag: %s\n",
        "5.3.1", "5.3.2"),
    "woo-coupon-usage": ("=== WooCommerce Affiliate Plugin - Coupon Affiliates ===\nStable tag: trunk\n\n== Changelog ==\n\n= Version %s - 24th January 2024 =\n",
        "5.12.7", "5.12.8"),
    "specific-content-for-mobile": ("=== Specific Content For Mobile - Customize the mobile version without redirections ===\nStable tag: %s\n",
        "0.1.9.5", "0.1.9.6"),
    "advanced-access-manager": ("=== Advanced Access Manager - Restricted Content, Users & Roles ===\nStable tag: %s\n",
        "6.9.20", "6.9.21"),
    "post-smtp": ("=== POST SMTP Mailer - Email log, Delivery Failure Notifications ===\nStable tag: %s\n",
        "2.8.6", "2.8.7"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        for slug, (readme, old, new) in PRODUCTS.items():
            if self.path != "/wp-content/plugins/%s/readme.txt" % slug:
                continue
            if PRODUCT == "other":
                return self._send(200, "=== Another product ===\nStable tag: 1.0.0\n")
            if PRODUCT == slug:
                content = readme % (old if VULN else new)
                if TAGGED:
                    content += "\n== Changelog ==\n\n= 0.1.9.6 =\n* Checked: Testing\n\n= 0.1.9.5 =\n"
                return self._send(200, content)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
