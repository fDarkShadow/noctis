#!/usr/bin/env python3
"""TI WooCommerce Wishlist ajax.php cookie SQL injection mock (CVE-2026-124647).

TIW_MODE  vuln     2.0.6: the UNION in the tinv_wishlistkey cookie is run when it has 14 columns
          patched  the cookie is escaped, no row matches
          echo     reflects the cookie in a JSON title without evaluating it
The plugin readme is not served, so only the active check can report.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("TIW_MODE", "patched")
AJAX = "/wp-content/plugins/ti-woocommerce-wishlist/includes/api/ajax.php"
EMPTY = '{"products":[],"counter":0}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "{}")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != AJAX:
            return self._send(404, "{}")
        if self.headers.get("X-WP-Nonce") is None:
            return self._send(403, '{"error":"Forbidden: unauthorized request."}')
        cookie = self.headers.get("Cookie", "")
        key = unquote(cookie.partition("tinv_wishlistkey=")[2].split(";")[0])
        if MODE == "echo":
            return self._send(200, json.dumps({"products": {"1": {"1": {"title": key}}}}, separators=(",", ":")))
        m = re.match(r"x'UNION/\*\*/SELECT/\*\*/((?:1,){10})1,0x70,CONCAT\(0x4e4354,(\d+)\*(\d+)\),0x78#$", key)
        if MODE != "vuln" or not m:
            return self._send(200, EMPTY)
        title = "NCT%d" % (int(m.group(2)) * int(m.group(3)))
        row = {"ID": 1, "title": title, "status": "p", "share_key": "x", "in": [1]}
        self._send(200, json.dumps({"products": {"1": {"1": row}}, "counter": 1}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
