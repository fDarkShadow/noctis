#!/usr/bin/env python3
"""WordPress Upsell Order Bump mock: vuln (3.1.4), patched (3.1.5), old (no AJAX action) or other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("BUMP_MODE", "patched")
DIR = os.environ.get("BUMP_DIR", "")
README_FILE = "/wp-content/plugins/upsell-order-bump-offer-for-woocommerce/readme.txt"
VERSION = {"patched": "3.1.5", "old": "2.1.0"}.get(MODE, "3.1.4")
README = ("=== Upsell Funnel Builder for WooCommerce \u2013 Create Upsells, Cross-Sells, Order Bumps. === \n\n"
          "Contributors: wpswings\nStable tag: " + VERSION + "\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and self.path.split("?")[0] == DIR + README_FILE:
            self._send(200, README, "text/plain; charset=utf-8")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if self.path != DIR + "/wp-admin/admin-ajax.php":
            self._send(404, "Not Found")
        elif MODE in ("old", "other") or form.get("action") != ["add_to_cart_fbt_product"]:
            self._send(400, "0")
        elif MODE == "patched":
            self._send(403, "-1")
        else:
            self._send(200, '{"wps_product_added":"yes"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
