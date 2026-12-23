#!/usr/bin/env python3
"""Mock of a WordPress site using jet-engine (CVE-2026-56068, CVE-2026-4662; JE_VERSION overrides the release).
Modes: vuln (3.8.10.2), patched (3.8.11), inner (assets only on a linked page), subdir
(site under /blog), noversion (asset versions stripped), other (another plugin's assets)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("JE56068_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = os.environ.get("JE_VERSION") or ("3.8.11" if MODE == "patched" else "3.8.10.2")
SLUG = "jet-engine-addon" if MODE == "other" else "jet-engine"
QUERY = "" if MODE == "noversion" else "?ver=" + VERSION
ASSETS = (
    f"<link rel='stylesheet' href='{PREFIX}/wp-content/plugins/{SLUG}/assets/css/frontend.css{QUERY}' media='all' />\n"
    f"<script src=\"{PREFIX}/wp-content/plugins/{SLUG}/assets/js/frontend/frontend.js{QUERY}\"></script>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == PREFIX + "/":
            head = "" if MODE == "inner" else ASSETS
            self._send(200, f"<html><head>{head}</head><body><a href='{PREFIX}/shop/'>Shop</a></body></html>")
        elif path == PREFIX + "/shop/":
            self._send(200, f"<html><head>{ASSETS}</head><body>Listing</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
