#!/usr/bin/env python3
"""Mock of a WordPress site with Széchenyi 2020 Logo (CVE-2025-39429). Modes: vuln (1.1), patched (1.2), subdir, other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SZ39429_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "1.2" if MODE == "patched" else "1.1"
HEADER = "=== Another Plugin ===\nContributors: somebody" if MODE == "other" else "=== Széchenyi 2020 Logo ===\nContributors: foldesistudio"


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
        readme = PREFIX + "/wp-content/plugins/szechenyi-2020-logo/readme.txt"
        if path == readme or (MODE == "other" and path.endswith("/readme.txt")):
            self._send(200, f"{HEADER}\nRequires at least: 5.0\nStable tag: {VERSION}\n", "text/plain; charset=utf-8")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
