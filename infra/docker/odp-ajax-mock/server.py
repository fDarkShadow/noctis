#!/usr/bin/env python3
"""WordPress mock for the Order Delivery & Pickup Location Date Time plugin (CVE-2024-55997).

ODP_MODE=vuln: the add-store action is registered for anonymous visitors (200, empty page).
ODP_MODE=patched: it is not (400 "0") and the readme announces a later release.
ODP_VARIANT: catchall (200 empty for everything), noreadme (action only), noaction (readme only).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("ODP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("ODP_VARIANT", "")
PREFIX = os.environ.get("ODP_PREFIX", "")  # WordPress installed in a subdirectory
README = "/wp-content/plugins/order-delivery-pickup-location-date-time-free-version/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VARIANT == "catchall":
            return self._send(200, "")
        if self.path == PREFIX + README and VARIANT != "noreadme":
            version = "1.1.0" if VULN else "1.2.0"
            return self._send(200, "=== Order Delivery & Pickup Location Date Time ( Free Version ) ===\n"
                                   f"Stable tag: {version}\n")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        action = parse_qs(self.rfile.read(length).decode(errors="replace")).get("action", [""])[0]
        if VARIANT == "catchall":
            return self._send(200, "")
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if VULN and VARIANT != "noaction" and action == "arch_woo_delivery_add_store":
            return self._send(200, "")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
