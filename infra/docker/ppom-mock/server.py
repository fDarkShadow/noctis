#!/usr/bin/env python3
"""Mock of the PPOM readme for noctis."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PPOM_MODE", "patched")  # vuln, patched, other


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
        if self.path == "/wp-content/plugins/woocommerce-product-addon/readme.txt":
            if MODE == "other":
                self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
                return
            version = os.environ.get("PPOM_VERSION") or ("34.0.10" if MODE.startswith("vuln") else "34.0.11")
            title = os.environ.get("PPOM_TITLE") or "PPOM - Product Addons & Custom Fields for WooCommerce"
            self._send(200, "=== " + title + " ===\nContributors: themeisle\nTags: product addons, woocommerce product addons\n"
                       "Stable tag: %s\n" % version)
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
