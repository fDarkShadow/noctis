#!/usr/bin/env python3
"""JetSearch WordPress plugin mock (CVE-2026-49079): front page loading the plugin's assets.

JETSEARCH_MODE: vuln (3.5.17), patched (3.5.17.1), other (not this product).
JETSEARCH_PREFIX: subdirectory WordPress is installed in.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("JETSEARCH_MODE", "patched")
PREFIX = os.environ.get("JETSEARCH_PREFIX", "")
VERSION = "3.5.17.1" if MODE == "patched" else "3.5.17"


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
        url = urlsplit(self.path).path
        if url != (PREFIX + "/" if PREFIX else "/"):
            self._send(404, "Not found", "text/plain")
            return
        base = PREFIX + "/wp-content/plugins/jet-search/assets/"
        if MODE == "other":
            # another plugin, plus an asset of this one that carries the WordPress version
            tags = (f'<link rel="stylesheet" href="{PREFIX}/wp-content/plugins/other-plugin/assets/css/jet-search.css?ver=3.5.17">'
                    f'<script src="{base}js/vendor.js?ver=7.1.1"></script>')
        else:
            tags = (f'<link rel="stylesheet" href="{base}css/jet-search.css?ver={VERSION}">'
                    f'<script src="{base}js/vendor.js?ver=7.1.1"></script>')
        self._send(200, f"<!DOCTYPE html><html><head>{tags}</head><body>Home</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
