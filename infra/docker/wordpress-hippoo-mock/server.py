#!/usr/bin/env python3
"""WordPress Hippoo mock: vuln, patched, blocked (affected release, route refused), other (no Hippoo) or open (no Hippoo, data route open) or patched-open (fixed release, data route opened by something else)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HIPPOO_MODE", "patched")
DIR = os.environ.get("HIPPOO_DIR", "")
VERSION = "1.9.6" if MODE in ("patched", "patched-open") else "1.9.5"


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
        path, _, query = self.path.partition("?")
        ct = "application/json; charset=UTF-8"
        if path == DIR + "/" and query == "rest_route=/hippoo/v1/config" and MODE not in ("other", "open"):
            self._send(200, '{"hippoo":"true","hippoo_plugin_version":"%s","lang":"en-US"}' % VERSION, ct)
        elif path == DIR + "/" and query == "rest_route=/wc/v3/data":
            if MODE in ("vuln", "open", "patched-open"):
                self._send(200, '[{"slug":"continents","description":"List of supported continents."},{"slug":"countries"},{"slug":"currencies"}]', ct)
            else:
                self._send(401, '{"code":"woocommerce_rest_cannot_view","data":{"status":401}}', ct)
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
