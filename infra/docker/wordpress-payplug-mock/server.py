#!/usr/bin/env python3
"""PayPlug for WooCommerce mock (CVE-2026-39751).

PAYPLUG_MODE    vuln    3.1.0: update_applepay_order goes on with an unknown order and fails with HTTP 500
                patched 3.1.1: HTTP 403 "Invalid order."
                waf     a firewall answers 403 with its own block page
                absent  no Apple Pay handler: wc-ajax falls through to the home page (200)
PAYPLUG_VERSION version announced by the readme (default 3.1.0 vuln / 3.1.1 patched)
PAYPLUG_PREFIX  directory WordPress lives under (default "")
PAYPLUG_TITLE   first readme line (other-product host)
PAYPLUG_CATCHALL "1": every POST answers 500
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PAYPLUG_MODE", "patched")
VERSION = os.environ.get("PAYPLUG_VERSION", "3.1.0" if MODE == "vuln" else "3.1.1")
PREFIX = os.environ.get("PAYPLUG_PREFIX", "")
TITLE = os.environ.get("PAYPLUG_TITLE", "PayPlug for WooCommerce (Official)")
CATCHALL = os.environ.get("PAYPLUG_CATCHALL", "") == "1"
README = f"=== {TITLE} ===\nContributors: noctis\nStable tag: {VERSION}\n\n== Changelog ==\n= {VERSION} =\n* Release.\n"
CRITICAL = "<p>There has been a critical error on this website.</p>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == PREFIX + "/wp-content/plugins/payplug/readme.txt":
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if CATCHALL:
            self._send(500, CRITICAL)
        elif self.path == PREFIX + "/?wc-ajax=update_applepay_order" and MODE == "vuln":
            self._send(500, CRITICAL)
        elif self.path == PREFIX + "/?wc-ajax=update_applepay_order" and MODE == "patched":
            self._send(403, '{"success":false,"data":"Invalid order."}', "application/json")
        elif self.path == PREFIX + "/?wc-ajax=update_applepay_order" and MODE == "waf":
            self._send(403, "<html><body>Request blocked</body></html>")
        else:
            self._send(200, "<html><body>Shop</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
