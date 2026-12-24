#!/usr/bin/env python3
"""style.css of a WordPress theme (CVE-2025-60066, -60067, -60069, -60071) and the Anchor smooth scroll
readme.txt (CVE-2025-60072).

THEME: theme slug, or anchor for the plugin. MODE: vuln (last affected version), patched (first version outside the CVE range).
VERSION_OVERRIDE: theme version to publish instead of the table one (CVE-2024-13790).
PREFIX: subdirectory WordPress is installed in. OTHER: another product under the same path.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

# slug: (Theme Name header, author, last affected version, first version outside the range)
THEMES = {
    "katelyn": ("Katelyn", "Axiomthemes", "1.0.10", "1.0.11"),
    "giardino": ("Giardino", "Axiomthemes", "1.1.10", "1.1.11"),
    "minimog": ("MinimogWP", "ThemeMove", "3.9.6", "3.9.7"),
    "riode": ("Riode", "D-THEMES", "1.6.23", "1.6.24"),
}
THEME = os.environ.get("THEME", "katelyn")
PREFIX = os.environ.get("PREFIX", "")
VULN = os.environ.get("MODE") == "vuln"
OTHER = os.environ.get("OTHER")

if THEME == "anchor":
    PATH = f"{PREFIX}/wp-content/plugins/anchor-smooth-scroll/readme.txt"
    NAME, VERSION = ("Bookstore" if OTHER else "Anchor smooth scroll"), ("1.0.2" if VULN else "1.0.3")
    BODY = f"=== {NAME} ===\nContributors: processby, storky87\nStable tag: {VERSION}\n"
    CTYPE = "text/plain"
else:
    PATH = f"{PREFIX}/wp-content/themes/{THEME}/style.css"
    NAME, AUTHOR, AFFECTED, FIXED = THEMES[THEME]
    DOMAIN = THEME
    VERSION = os.environ.get("VERSION_OVERRIDE") or (AFFECTED if VULN else FIXED)
    if OTHER:
        NAME, AUTHOR, DOMAIN = "Bookstore", "Someone", "bookstore"
    BODY = f"/*\nTheme Name: {NAME}\nAuthor: {AUTHOR}\nVersion: {VERSION}\nText Domain: {DOMAIN}\n*/\n"
    CTYPE = "text/css"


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
        if urlsplit(self.path).path == PATH:
            self._send(200, BODY, CTYPE)
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
