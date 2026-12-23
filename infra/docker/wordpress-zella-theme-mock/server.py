#!/usr/bin/env python3
"""Zella WordPress theme stylesheet (CVE-2026-75873). vuln: 2.0.7, patched: 2.6.3, other: another theme."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ZELLA_MODE", "patched")
NAME, VERSION = {"vuln": ("Zella", "2.0.7"), "patched": ("Zella", "2.6.3"),
                 "other": ("Zella Child", "1.0")}[MODE]
CSS = "/*\nTheme Name: %s\nVersion: %s\nRequires at least: 6.0\n*/\n" % (NAME, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == "/wp-content/themes/zella-theme/style.css"
        body = (CSS if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/css" if found else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
