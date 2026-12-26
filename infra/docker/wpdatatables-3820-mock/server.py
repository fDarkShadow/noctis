#!/usr/bin/env python3
"""wpDataTables WordPress plugin mock (CVE-2024-3820): front page loading the plugin's assets.

WPDT_MODE: vuln (6.3.1), patched (6.3.2), free (3.4.2.50), other (not this product).
WPDT_PREFIX: subdirectory WordPress is installed in.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WPDT_MODE", "patched")
PREFIX = os.environ.get("WPDT_PREFIX", "")
VERSION = {"patched": "6.3.2", "free": "3.4.2.50"}.get(MODE, "6.3.1")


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
        base = PREFIX + "/wp-content/plugins/wpdatatables/assets/"
        if MODE == "other":
            # another plugin, plus an asset of this one that carries the WordPress version
            tags = (f'<link rel="stylesheet" href="{PREFIX}/wp-content/plugins/other-plugin/assets/css/wdt-skins/material.css?ver=6.3.1">'
                    f'<script src="{base}js/wpdatatables/wdt.funcs.js?ver=5.1.1"></script>')
        else:
            tags = (f'<link rel="stylesheet" href="{base}css/wdt-skins/material.css?ver={VERSION}">'
                    f'<script src="{base}js/wpdatatables/wdt.funcs.js?ver=5.1.1"></script>')
        self._send(200, f"<!DOCTYPE html><html><head>{tags}</head><body>Home</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
