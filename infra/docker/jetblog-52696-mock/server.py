#!/usr/bin/env python3
"""Mock of a WordPress site using JetBlog (CVE-2026-52696). Modes: vuln (2.4.8), patched (2.4.8.1),
inner (assets on a linked page), subdir (under /blog), noversion, other (another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("JB52696_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "2.4.8.1" if MODE == "patched" else "2.4.8"
SLUG = "jet-blog-addon" if MODE == "other" else "jet-blog"
QUERY = "" if MODE == "noversion" else "?ver=" + VERSION
ASSETS = (
    f"<link rel='stylesheet' href='{PREFIX}/wp-content/plugins/{SLUG}/assets/css/jet-blog.css{QUERY}' media='all' />\n"
    f"<script src=\"{PREFIX}/wp-content/plugins/{SLUG}/assets/js/jet-blog.min.js{QUERY}\"></script>"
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
            self._send(200, f"<html><head>{head}</head><body><a href='{PREFIX}/news/'>News</a></body></html>")
        elif path == PREFIX + "/news/":
            self._send(200, f"<html><head>{ASSETS}</head><body>Posts</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
