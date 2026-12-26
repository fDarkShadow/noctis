#!/usr/bin/env python3
"""Ultimate Store Kit add-to-wishlist mock (CVE-2025-39588).

USK_MODE    vuln | vuln_debug | readme_only | patched | patched_old_readme | always500 | other
            cmp_vuln | cmp_vuln_debug | cmp_readme_only | cmp_patched | cmp_patched_old_readme  (CVE-2024-5335,
            add-to-compare)
USK_PREFIX  optional WordPress directory (e.g. /wordpress)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("USK_MODE", "patched")
PREFIX = os.environ.get("USK_PREFIX", "")
VERSION = "2.4.1" if MODE in ("patched", "always500") else "2.4.0"
if MODE.startswith("cmp_"):
    VERSION = "2.0.0" if MODE == "cmp_patched" else "1.6.4"
ADDED = '{"status":1,"message":"Wishlist item Added!","action":"added","count":1}'
FATAL = "<p>There has been a critical error on this website.</p>"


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
        if MODE != "other" and self.path == PREFIX + "/wp-content/plugins/ultimate-store-kit/readme.txt":
            return self._send(200, "=== Ultimate Store Kit - Elementor powered WooCommerce Builder ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (VERSION, VERSION), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "always500":
            return self._send(500, FATAL)
        if MODE.startswith("cmp_"):
            if "action=usk_add_to_compare_products" not in body:
                return self._send(400, "0")
            if MODE == "cmp_readme_only":
                return self._send(403, "Forbidden")
            cookie = unquote(self.headers.get("Cookie") or "")
            if MODE.startswith("cmp_vuln") and re.search(r'_ultimate_store_kit_compare_products=.*O:8:"DateTime":0:\{\}', cookie):
                if MODE == "cmp_vuln_debug":
                    return self._send(200, "Fatal error: Uncaught Error: Invalid serialization data for DateTime object")
                return self._send(500, FATAL)
            return self._send(200, '{"count":2,"action":"added","status":1,"message":"Added","url":""}', "application/json")
        if MODE == "other" or "action=usk_add_to_wishlist" not in body:
            return self._send(400, "0")
        if MODE == "readme_only":
            return self._send(403, "Forbidden")
        cookie = unquote(self.headers.get("Cookie") or "")
        # unserialize() instantiates only when the declared class-name length is right.
        if MODE.startswith("vuln") and re.search(r'_ultimate_store_kit_wishlist=O:8:"DateTime":0:\{\}', cookie):
            if MODE == "vuln_debug":
                return self._send(200, "Fatal error: Uncaught Error: Invalid serialization data for DateTime object")
            return self._send(500, FATAL)
        self._send(200, ADDED, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
