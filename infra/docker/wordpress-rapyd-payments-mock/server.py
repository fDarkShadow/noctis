#!/usr/bin/env python3
"""WordPress with Rapyd Payment Extension for WooCommerce (CVE-2025-30618): readme.txt and generate_token.

RAPYD_MODE: vuln (any class name is instantiated), patched (class names are allow-listed),
broken (every action request fails: must not be reported).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RAPYD_MODE", "patched")
VERSION = os.environ.get("RAPYD_VERSION", "1.2.0" if MODE == "vuln" else "1.2.1")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/rapyd-payments/readme.txt":
            self._send(200, "=== Rapyd Payment Extension for WooCommerce ===\nStable tag: %s\n" % VERSION, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != ["generate_token"]:
            self._send(400, "0")
        elif MODE == "broken":
            self._send(500, "<p>There has been a critical error on this website.</p>")
        elif "class_name" not in form:
            self._send(200, "")
        elif MODE == "vuln":
            self._send(500, "<p>There has been a critical error on this website.</p>")
        else:
            self._send(400, '{"error":"Invalid class name"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
