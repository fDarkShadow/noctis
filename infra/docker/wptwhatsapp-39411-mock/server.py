#!/usr/bin/env python3
"""Mock of a WordPress site with WhatsApp Click to Chat (wpt-whatsapp) (CVE-2025-39411). Modes: vuln (2.2.12), patched (2.2.13), subdir, assets, inner, noversion, libs, other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WA39411_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "2.2.13" if MODE == "patched" else "2.2.12"
SLUG = "wpt-whatsapp-addon" if MODE == "other" else "wpt-whatsapp"
QUERY = "" if MODE == "noversion" else "?ver=" + VERSION
BASE = f"{PREFIX}/wp-content/plugins/{SLUG}/"
ASSETS = (
    f"<link rel='stylesheet' href='{BASE}assets/css/whatsapp.css{QUERY}' media='all' />\n"
    f"<script src=\"{BASE}assets/js/whatsapp.js{QUERY}\"></script>"
)
if MODE == "libs":
    ASSETS = f"<script src=\"{BASE}assets/vendor/intl-tel-input/js/intlTelInput.min.js?ver=1.2.0\"></script>"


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
        if MODE not in ("assets", "inner", "noversion", "libs") and path == f"{BASE}readme.txt":
            self._send(200, f"=== WhatsApp Click to Chat Plugin for WordPress ===\nStable tag: {VERSION}\n", "text/plain")
        elif path == PREFIX + "/":
            head = "" if MODE == "inner" else ASSETS
            self._send(200, f"<html><head>{head}</head><body><a href='{PREFIX}/news/'>News</a></body></html>")
        elif path == PREFIX + "/news/":
            self._send(200, f"<html><head>{ASSETS}</head><body>Posts</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
