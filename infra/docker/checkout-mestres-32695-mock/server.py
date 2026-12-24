#!/usr/bin/env python3
"""/wp-content/plugins/checkout-mestres-wp/readme.txt. MESTRES_MODE: vuln | vuln_old | patched | other"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MESTRES_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/wp-content/plugins/checkout-mestres-wp/readme.txt":
            return self._send(404, "Not found")
        version = {"patched": "8.7.5.1", "vuln_old": "7.3.2"}.get(MODE, "8.7.5")
        head = "=== Another Plugin ===" if MODE == "other" else ("=== Plugin Name ===\nContributors: mestresdowp" if MODE == "vuln_old" else "=== Checkout Mestres do WP for WooCommerce ===")
        self._send(200, head + "\nStable tag: " + version + "\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
