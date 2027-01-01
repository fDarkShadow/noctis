#!/usr/bin/env python3
"""WordPress mock of AfterShip Tracking (CVE-2025-58201).

VERSION   release announced by the readme
STATE     open (actions answer without token) | fixed (token required) | off (files present, plugin or
          WooCommerce switched off) | blocked (admin-ajax filtered)
TITLE     readme title line
PREFIX    directory WordPress lives under (default "")
CATCHALL  1: every admin-ajax action gets the cart answer
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VERSION = os.environ.get("VERSION", "1.17.18")
STATE = os.environ.get("STATE", "fixed")
TITLE = os.environ.get("TITLE", "AfterShip Tracking - All-In-One WooCommerce Order Tracking (Free plan available)")
PREFIX = os.environ.get("PREFIX", "")
CATCHALL = os.environ.get("CATCHALL") == "1"

CART = ('{"success":true,"data":{"cart":[],"fees":[],"totals":{"subtotal":0,"subtotal_tax":0,"total":0,'
        '"total_tax":0},"currency":"USD"}}')
REFUSED = ('{"meta":{"code":40300,"type":"SECURITY_VERIFICATION_FAILED",'
           '"message":"Security verification failed"},"data":[]}')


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
        if urlsplit(self.path).path == PREFIX + "/wp-content/plugins/aftership-woocommerce-tracking/readme.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSION), "text/plain; charset=UTF-8")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if STATE == "blocked":
            return self._send(403, "Forbidden")
        action = parse_qs(body).get("action", [""])[0]
        if CATCHALL:
            return self._send(200, CART, "application/json; charset=UTF-8")
        if action == "aftership_get_cart_details" and STATE != "off":
            return self._send(200, CART if STATE == "open" else REFUSED, "application/json; charset=UTF-8")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
