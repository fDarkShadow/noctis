#!/usr/bin/env python3
"""WordPress mock for the Recipe Card Blocks version test (CVE-2025-62019).

MOCK_MODE: vuln (3.4.8), patched (3.4.9) or other (another plugin under the same path).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
TITLE = "Another Plugin" if MODE == "other" else "Recipe Card Blocks for Gutenberg & Elementor"
VERSION = "3.4.9" if MODE == "patched" else "3.4.8"
README = f"=== {TITLE} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Release.\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def do_GET(self):
        found = urlsplit(self.path).path == "/wp-content/plugins/recipe-card-blocks-by-wpzoom/readme.txt"
        body = (README if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
