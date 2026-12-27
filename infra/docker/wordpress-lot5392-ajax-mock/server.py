#!/usr/bin/env python3
"""admin-ajax.php mock for the Product Delivery Date Lite (CVE-2024-38702) and Wholesale Suite (CVE-2024-38745) feeds.

LOT5392_MODE=vuln runs the anonymous handlers as the affected releases do; "patched" refuses them as the fixed releases do.
LOT5392_PLUGIN=absent answers like a WordPress site without the plugin, "catchall" answers 200 "0" to everything.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5392_MODE", "patched") == "vuln"
PLUGIN = os.environ.get("LOT5392_PLUGIN", "present")
PREFIX = os.environ.get("LOT5392_PREFIX", "")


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
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if PLUGIN == "catchall":
            return self._send(200, "0")
        if urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        form = parse_qs(raw, keep_blank_values=True)
        action = form.get("action", [""])[0]
        if PLUGIN == "present" and action == "prdd_delete_all_special_delivery":
            if VULN:
                return self._send(200, "0")
            return self._send(200, '{"success":false}', "application/json")
        if PLUGIN == "present" and action == "get_product_wholesale_prices_ajax":
            nonce = form.get("nonce", [None])[0]
            if nonce is None and VULN:
                return self._send(200, "")
            return self._send(200, "0")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
