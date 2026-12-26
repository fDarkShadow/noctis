#!/usr/bin/env python3
"""wpDataTables WordPress plugin mock for CVE-2024-3821: front page loading the plugin's assets.

WPDT_MODE: vuln (premium 6.3.1), vuln632 (premium 6.3.2, no readme.txt), free (6.3.2 with readme.txt),
patched (6.4), other (not this product). WPDT_PREFIX: subdirectory WordPress is installed in.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WPDT_MODE", "patched")
if MODE == "vuln":
    VERSION = "6.3.1"
elif MODE == "patched":
    VERSION = "6.4"
else:
    VERSION = "6.3.2"
PREFIX = os.environ.get("WPDT_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        plugin = PREFIX + "/wp-content/plugins/wpdatatables/"
        if path == plugin + "readme.txt" and MODE == "free":
            return self._send(200, "=== wpDataTables ===\nStable tag: 6.3.2\n", "text/plain")
        if path != (PREFIX + "/" if PREFIX else "/"):
            return self._send(404, "Not found", "text/plain")
        if MODE == "other":
            plugin = PREFIX + "/wp-content/plugins/other-plugin/"
        self._send(200, f'<!DOCTYPE html><html><head><link rel="stylesheet" '
                        f'href="{plugin}assets/css/wdt-skins/material.css?ver={VERSION}"></head><body>Home</body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
