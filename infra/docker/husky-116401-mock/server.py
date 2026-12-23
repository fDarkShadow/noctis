#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: 1.4.6; patched: 1.4.7; subdir: 1.4.6 under /blog; other: another plugin's readme.
MODE = os.environ.get("HUSKY_MODE", "patched")
VERSION = "1.4.7" if MODE == "patched" else "1.4.6"
README = "=== HUSKY - Products Filter Professional for WooCommerce ===\nStable tag: %s\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        prefix = "/blog" if MODE == "subdir" else ""
        if self.path == prefix + "/wp-content/plugins/woocommerce-products-filter/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Filter ===\nStable tag: 1.0.0\n")
            return self._send(200, README % VERSION)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
