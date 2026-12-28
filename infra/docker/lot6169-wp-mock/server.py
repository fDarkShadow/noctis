#!/usr/bin/env python3
"""WordPress readme mock for CVE-2025-31642, 31898, 31899, 31900 and 31901 (MOCK_PRODUCT picks the plugin)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6169_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "other": another plugin on every readme path. "echo": echoes each request path.
VARIANT = os.environ.get("MOCK_VARIANT", "")

PLUGINS = {
    # product: (folder, readme title, affected release, later release)
    "wpchurch": ("church-management", "WPCHURCH - Church Management", "2.7.0", "2.7.1"),
    "mediaview": ("mediaview", "MediaView", "1.1.2", "1.1.3"),
    "awesome": ("awesome-logos", "Awesome Logos", "1.2", "1.3"),
    "lexicata": ("lexicata", "Lexicata", "1.3.2", "1.3.3"),
    "digihood": ("wedesin-html-sitemap", "Digihood HTML Sitemap", "3.1.0", "3.1.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "echo":
            return self._send(200, self.path)
        folder, title, affected, later = PLUGINS[PRODUCT]
        if path != f"/wp-content/plugins/{folder}/readme.txt":
            return self._send(404, "Not found")
        if VARIANT == "other":
            title = "Some Other Plugin"
        release = affected if VULN else later
        return self._send(200, f"=== {title} ===\r\nStable tag: {release}\r\n")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
