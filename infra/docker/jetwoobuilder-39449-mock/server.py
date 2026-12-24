#!/usr/bin/env python3
"""Mock of a WordPress site with JetWooBuilder (CVE-2025-39449). Modes: vuln (2.1.18), patched (2.1.18.1), subdir, inner, noversion, libs, other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("JW39449_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "2.1.18.1" if MODE == "patched" else "2.1.18"
SLUG = "jet-woo-builder-addon" if MODE == "other" else "jet-woo-builder"
QUERY = "" if MODE == "noversion" else "?ver=" + VERSION
BASE = f"{PREFIX}/wp-content/plugins/{SLUG}/"
ASSETS = (
    f"<link rel='stylesheet' href='{BASE}assets/css/frontend.css{QUERY}' media='all' />\n"
    f"<script src=\"{BASE}assets/js/frontend.min.js{QUERY}\"></script>"
)
if MODE == "libs":
    ASSETS = f"<script src=\"{BASE}assets/lib/anime-js/anime.min.js?ver=1.2.0\"></script>"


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
            self._send(200, f"<html><head>{head}</head><body><a href='{PREFIX}/news/'>News</a></body></html>")
        elif path == PREFIX + "/news/":
            self._send(200, f"<html><head>{ASSETS}</head><body>Posts</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
