#!/usr/bin/env python3
"""style.css of a WordPress theme (CVE-2025-69161, -69162, -69163, -69165, -69167).

THEME: theme slug. MODE: vuln (last affected version), patched (first version outside the CVE range).
PREFIX: subdirectory WordPress is installed in. OTHER: another theme under the same path.
CHILD: an unrelated child theme of the same name (Template header).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

# slug: (Theme Name header, last affected version, first fixed version)
THEMES = {
    "snowy": ("Snowy", "1.13", "1.14"),
    "grecko": ("Grecko", "5.17", "5.18"),
    "wineshop": ("WineShop", "3.17", "3.18"),
    "choreo": ("Choreo", "1.6", "1.7"),
    "eros": ("Eros", "1.3", "1.4"),
}
THEME = os.environ.get("THEME", "snowy")
PREFIX = os.environ.get("PREFIX", "")
NAME, AFFECTED, FIXED = THEMES[THEME]
if os.environ.get("OTHER"):
    NAME = "Bookstore"
CHILD = "Template: twentytwelve\n" if os.environ.get("CHILD") else ""
VERSION = AFFECTED if os.environ.get("MODE") == "vuln" else FIXED


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path == f"{PREFIX}/wp-content/themes/{THEME}/style.css":
            self._send(200, f"/*\nTheme Name: {NAME}\n{CHILD}Version: {VERSION}\nText Domain: {THEME}\n*/\n", "text/css")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
