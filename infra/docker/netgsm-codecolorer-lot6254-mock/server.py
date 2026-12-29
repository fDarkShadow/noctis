#!/usr/bin/env python3
"""WordPress readme mock for Netgsm, GLS Shipping for WooCommerce, CodeColorer, Faraz SMS and Export Media URLs
(MOCK_PRODUCT). MOCK_VARIANT=other serves another product's readme under the same path; MOCK_PREFIX moves
WordPress into a sub-directory."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "netgsm")
OTHER = os.environ.get("MOCK_VARIANT", "") == "other"
PREFIX = os.environ.get("MOCK_PREFIX", "")

# slug, readme title, last affected version, later version, readme file name
PLUGINS = {
    "netgsm": ("netgsm", "Netgsm", "2.9.63", "2.9.64", "readme.txt"),
    "gls": ("gls-shipping-for-woocommerce", "GLS Shipping for WooCommerce", "1.4.0", "1.4.1", "README.txt"),
    "cc": ("codecolorer", "CodeColorer", "0.10.1", "0.10.2", "readme.txt"),
    "faraz": ("farazsms", "افزونه پیامک حرفه ای فراز اس ام اس", "2.7.3", "2.7.4", "readme.txt"),
    "emu": ("export-media-urls", "Export Media URLs", "2.2", "2.3", "readme.txt"),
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
        slug, title, old, new, name = PLUGINS[PRODUCT]
        if urlsplit(self.path).path != "%s/wp-content/plugins/%s/%s" % (PREFIX, slug, name):
            return self._send(404, "Not found")
        version = old if VULN else new
        if OTHER:
            title = "Another Plugin"
        return self._send(200, "=== %s ===\r\nStable tag: %s\r\n\r\n== Changelog ==\r\n" % (title, version))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
