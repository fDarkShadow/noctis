#!/usr/bin/env python3
"""Readmes of the 2024 lot 4120 WordPress plugins, plus WholesaleX's confirmation_code handler.

MODE: vuln or patched. PRODUCT: checkout, pieregister, wholesalex, salon, wpmigrate or other (another plugin's
readme under every slug). BEHAVIOR: lite (WP Migrate Lite readme in the Pro folder), always500 (every front page
request fails), inactive (WholesaleX readme present but the plugin does not run).
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT4120_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
BEHAVIOR = os.environ.get("BEHAVIOR", "")

# product -> (slug, readme lines before the Stable tag, vulnerable version, fixed version)
PLUGINS = {
    "checkout": ("phppoet-checkout-fields",
                 "=== WooCommerce Easy Checkout Field Editor, Fees & Discounts ===\n", "3.5.12", "3.5.13"),
    "pieregister": ("pie-register",
                    "\ufeff=== Registration Forms - User Registration Forms ===\n\nContributors: pieregister, genetech\n",
                    "3.8.3.1", "3.8.3.2"),
    "wholesalex": ("wholesalex", "===  WholesaleX - WooCommerce Wholesale Plugin ===\n", "1.3.2", "1.3.3"),
    "salon": ("salon-booking-system", "=== Salon booking system ===\n", "9.5", "9.5.1"),
    "wpmigrate": ("wp-migrate-db-pro", "=== WP Migrate ===\n", "2.6.10", "2.6.11"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path.endswith("/readme.txt"):
            for name, (slug, head, old, new) in PLUGINS.items():
                if url.path != "/wp-content/plugins/%s/readme.txt" % slug:
                    continue
                if PRODUCT == "other":
                    return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n", "text/plain")
                if PRODUCT == name:
                    if BEHAVIOR == "lite":
                        head = "=== WP Migrate Lite - WordPress Migration Made Easy ===\n"
                    return self._send(200, head + "Stable tag: %s\n" % (old if VULN else new), "text/plain")
            return self._send(404, "Not found")
        if url.path == "/":
            if BEHAVIOR == "always500":
                return self._send(500, "<p>There has been a critical error on this website.</p>")
            code = parse_qs(url.query).get("confirmation_code", [""])[0]
            if PRODUCT == "wholesalex" and VULN and BEHAVIOR != "inactive" and code:
                data = base64.b64decode(code)
                if data.startswith(b'O:8:"stdClass"'):
                    return self._send(500, "<p>There has been a critical error on this website.</p>")
            return self._send(200, "<html><title>Shop</title></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
