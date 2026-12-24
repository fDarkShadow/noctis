#!/usr/bin/env python3
"""style.css of a WordPress theme (CVE-2025-53437 to -53441).

THEME: theme slug. MODE: vuln (last affected version), patched (first version outside the CVE range).
PREFIX: subdirectory WordPress is installed in. OTHER: another theme under the same path.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

# slug: (Theme Name header, author, last affected version, first version outside the range)
THEMES = {
    "greenorganic": ("Greenorganic", "ApusTheme", "2.45", "2.46"),
    "fitline": ("FitLine", "Axiomthemes", "1.6", "1.7"),
    "harper": ("Harper", "Axiomthemes", "1.13", "1.14"),
    "confidant": ("Confidant", "Axiomthemes", "1.4", "1.5"),
    "greeny": ("Greeny", "Axiomthemes", "2.6", "2.7"),
}
THEME = os.environ.get("THEME", "greeny")
PREFIX = os.environ.get("PREFIX", "")
NAME, AUTHOR, AFFECTED, FIXED = THEMES[THEME]
DOMAIN = THEME
if os.environ.get("OTHER"):
    NAME, AUTHOR, DOMAIN = "Bookstore", "Someone", "bookstore"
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
            self._send(200, f"/*\nTheme Name: {NAME}\nAuthor: {AUTHOR}\nVersion: {VERSION}\nText Domain: {DOMAIN}\n*/\n", "text/css")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
