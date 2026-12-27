#!/usr/bin/env python3
"""WordPress stand-in for the Post Status Notifier and Edit WooCommerce Templates release checks.

MOCK_PRODUCT: psn | wet
MOCK_MODE: vuln | patched (next release) | other (no plugin) | catchall (same page for every request)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "psn")
MODE = os.environ.get("MOCK_MODE", "patched")

PLUGINS = {
    "psn": ("post-status-notifier-lite", "Post Status Notifier Lite", "1.11.6", "1.11.7"),
    "wet": ("woo-edit-templates", "Edit WooCommerce Templates", "1.1.2", "1.1.3"),
}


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
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome, Stable tag: 1.0</body></html>")
        slug, title, old, new = PLUGINS[PRODUCT]
        if MODE != "other" and self.path == f"/wp-content/plugins/{slug}/readme.txt":
            version = old if MODE == "vuln" else new
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain; charset=UTF-8")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
