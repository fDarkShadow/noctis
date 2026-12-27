#!/usr/bin/env python3
"""Active Products Tables for WooCommerce export (CVE-2024-32691).

MOCK_MODE: vuln (1.0.6.2) | patched (1.0.6.3, export answers "0") | blocked (1.0.6.2 readme, admin-ajax
refused) | other (no plugin) |
inactive (1.0.6.2 readme left by a deactivated plugin) | catchall (the export text on every request). MOCK_DIR: install sub-directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
DIR = os.environ.get("MOCK_DIR", "")
VERSION = "1.0.6.3" if MODE == "patched" else "1.0.6.2"
EXPORT = ('<div class="woot-content-in-popup"><p><textarea readonly=\'readonly\'>{"woot_tables":[],'
          '"woot_tables_columns":[],"woot_settings":[]}</textarea></div>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, EXPORT)
        if MODE != "other" and self.path == DIR + "/wp-content/plugins/profit-products-tables-for-woocommerce/readme.txt":
            return self._send(200, "=== Active Products Tables for WooCommerce ===\nStable tag: %s\n" % VERSION, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if MODE == "catchall":
            return self._send(200, EXPORT)
        if self.path != DIR + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        if MODE in ("other", "inactive") or form.get("action") != ["woot_get_smth"]:
            return self._send(400, "0")
        if form.get("what") != ["export"]:
            return self._send(200, '<div class="woot-content-in-popup"></div>')
        self._send(200, "0" if MODE == "patched" else EXPORT)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
