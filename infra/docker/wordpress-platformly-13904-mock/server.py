#!/usr/bin/env python3
"""Mock of a WordPress site for CVE-2024-13904: vuln, patched or other (no plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
DIR = os.environ.get("MOCK_DIR", "")
README = "=== Platform.ly for WooCommerce ===\nStable tag: trunk\n\n== Changelog ==\n\n= 1.0 =\n* a\n\n= 1.1.6 =\n* b\n" + ("\n= 1.1.7 =\n* c\n" if MODE == "patched" else "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "other":
            self._send(404, "Not Found")
            return
        if path == DIR + "/wp-content/plugins/platformly-for-woocommerce/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
