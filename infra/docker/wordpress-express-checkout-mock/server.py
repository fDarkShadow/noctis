#!/usr/bin/env python3
"""Mock of a WordPress plugin readme for CVE-2026-96818. Modes: vuln, patched, other (another plugin's readme)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPEC_MODE", "patched")
VERSION = "2.4.9" if MODE == "vuln" else "2.5.0"
NAME = "Some Other Plugin" if MODE == "other" else "WP Express Checkout (Fast Payments via PayPal & Stripe)"
if MODE == "other":
    VERSION = "1.0.0"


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
        if self.path == "/wp-content/plugins/wp-express-checkout/readme.txt":
            self._send(200, f"=== {NAME} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Release.\n")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
