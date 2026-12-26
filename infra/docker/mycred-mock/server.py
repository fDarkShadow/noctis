#!/usr/bin/env python3
"""myCred mock for CVE-2024-43354. MYCRED_MODE: vuln | patched | other (product absent)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MYCRED_MODE", "patched")
VERSION = "2.7.2" if MODE == "vuln" else "2.7.3"
FILE = "/wp-content/plugins/mycred/readme.txt"
BODY = '=== myCred - Loyalty Points and Rewards plugin for WordPress and WooCommerce ===\nStable tag: {v}\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE != "other" and path == FILE:
            self._send(200, BODY.format(v=VERSION), "text/plain")
        elif path == "/":
            self._send(200, "<html><body>Home</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
