#!/usr/bin/env python3
"""Mock of a WooCommerce shop with SMS Alert (CVE-2026-54802). Modes: vuln (3.9.3), patched (3.9.4),
nowoo (3.9.3 without WooCommerce: readme only), subdir (under /blog), echo (catch-all returning
the order record for any option)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SMS54802_MODE", "patched")
VERSION = "3.9.4" if MODE == "patched" else "3.9.3"
README = f"=== SMS Alert - WooCommerce SMS, OTP Verification & Notifications ===\nContributors: cozyvision1\nStable tag: {VERSION}\n"
FRONT = "<html><head><title>Shop</title></head><body>Welcome</body></html>"
ORDER = ('{"Order details":{"id":0,"parent_id":0,"status":"","currency":"","total":0,'
         '"customer_id":0,"order_key":"","order_status":"pending","order_date":null,"Order Items":[]}}')

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        prefix = "/blog" if MODE == "subdir" else ""
        lookup = query.get("option") == ["fetch-order-variable"] and query.get("order_id")
        if url.path == prefix + "/":
            if MODE == "echo":
                # catch-all: the order record whatever the option
                self._send(200, ORDER, "application/json")
            elif lookup and MODE in ("vuln", "subdir"):
                self._send(200, ORDER, "application/json; charset=UTF-8")
            else:
                self._send(200, FRONT)
        elif url.path == prefix + "/wp-content/plugins/sms-alert/readme.txt" and MODE != "echo":
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
