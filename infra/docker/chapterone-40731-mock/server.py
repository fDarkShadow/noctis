#!/usr/bin/env python3
"""ChapterOne WordPress theme mock (CVE-2026-40731): style.css of the theme.

CHAPTERONE_MODE: vuln (1.7), patched (1.8), other (not this product).
CHAPTERONE_PREFIX: subdirectory WordPress is installed in.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CHAPTERONE_MODE", "patched")
PREFIX = os.environ.get("CHAPTERONE_PREFIX", "")
VERSION = "1.8" if MODE == "patched" else "1.7"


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
        if url == PREFIX + "/wp-content/themes/chapterone/style.css":
            name = "Bookstore" if MODE == "other" else "ChapterOne"
            self._send(200, f"/*\nTheme Name: {name}\nVersion: {VERSION}\nText Domain: chapterone\n*/\n", "text/css")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
