#!/usr/bin/env python3
"""WordPress mock for the readme version feeds of CVE-2024-38781, -39631, -39646 and -39647.

MOCK_PRODUCT: copysafe | contest | c404 | cf7filter
MOCK_VERSION: announced release of the plugin
MOCK_MODE:    readme | trunk (lagging stable tag, newest changelog heading is MOCK_VERSION)
              | lagging (stable tag 0.9, newest changelog heading is the fixed release)
              | other (another plugin's readme under the slug) | catchall (echoes every request)
MOCK_PREFIX mounts WordPress under a sub-directory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "contest")
MODE = os.environ.get("MOCK_MODE", "readme")
VERSION = os.environ.get("MOCK_VERSION", "1.0.0")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# product: (slug, readme name, title, fixed release, changelog prefix)
PRODUCTS = {
    "copysafe": ("wp-copysafe-web", "readme.txt", "CopySafe Web Protection", "4.0", ""),
    "contest": ("contest-gallery", "readme.txt", "Contest Gallery - Upload, Vote, Sell", "23.1.3", "V"),
    "c404": ("custom-404-pro", "readme.txt", "Custom 404 Pro", "3.11.2", ""),
    "cf7filter": ("cf7-message-filter", "README.txt", "Message Filter for Contact Form 7", "1.6.2", ""),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        slug, readme, title, fixed, prefix = PRODUCTS[PRODUCT]
        if MODE == "catchall":
            return self._send(200, f"<html>{title} Stable tag: {VERSION} {html.escape(unquote(self.path))}</html>",
                              "text/html")
        if urlsplit(self.path).path != f"{PREFIX}/wp-content/plugins/{slug}/{readme}":
            return self._send(404, "Not found")
        stable, newest = VERSION, VERSION
        if MODE == "trunk":
            stable = "0.9"
        if MODE == "lagging":
            stable, newest = "0.9", fixed
        if MODE == "other":
            title = "Another Plugin"
        self._send(200, f"=== {title} ===\nStable tag: {stable}\n\n== Changelog ==\n\n= {prefix}{newest} =\n* Release\n")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
