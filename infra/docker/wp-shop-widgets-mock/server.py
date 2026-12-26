#!/usr/bin/env python3
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("WPSHOP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")

PRODUCTS = {
    "piraeus": ("woo-payment-gateway-for-piraeus-bank", "README.txt",
                "Piraeus Bank WooCommerce Payment Gateway", "1.6.5.1", "1.7.0"),
    "crypto": ("cryptocurrency-price-ticker-widget", "readme.txt",
               "Cryptocurrency Widgets - Price Ticker & Coins List", "2.6.5", "2.6.6"),
    "stripe": ("payment-gateway-stripe-and-woocommerce-integration", "readme.txt",
               "Stripe Payment Plugin for WooCommerce ", "3.7.9", "3.8.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if PRODUCT in PRODUCTS:
            slug, readme, title, old, new = PRODUCTS[PRODUCT]
            if self.path == f"/wp-content/plugins/{slug}/{readme}":
                version = old if VULN else new
                self._send(200, f"=== {title} ===\nContributors: noctis\nStable tag: {version}\n\nMock readme.\n")
                return
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if PRODUCT != "stripe" or self.path != "/?wc-api=wt_stripe":
            self._send(404, "Not found")
            return
        try:
            object_id = json.loads(raw)["data"]["object"]["id"]
        except (ValueError, KeyError, TypeError):
            object_id = ""
        sleep = re.search(r"^x' UNION SELECT NULL FROM \(SELECT SLEEP\((\d)\)\)s\d+ -- -$", object_id)
        if VULN and sleep:
            time.sleep(int(sleep.group(1)))
        self._send(200, "", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
