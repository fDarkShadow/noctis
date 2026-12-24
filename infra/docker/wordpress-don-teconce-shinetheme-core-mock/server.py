#!/usr/bin/env python3
"""Wolmart Core / Riode Core / Uroan Core / Emerce Core / Traveler Code version mock.

WP_MODE:     vuln | patched
LOT_PRODUCT: the plugin slug
LOT_VARIANT: assets  no readme.txt, the version only shows on the home page assets
             libs    no readme.txt, the home page only loads bundled libraries
             other   the readme.txt belongs to another product
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
SLUG = os.environ.get("LOT_PRODUCT", "wolmart-core")
VARIANT = os.environ.get("LOT_VARIANT", "")
# slug: (readme title, asset, last vulnerable version, first fixed version)
PRODUCTS = {
    "wolmart-core": ("Wolmart Core", "assets/js/frontend.js", "1.9.6", "1.9.7"),
    "riode-core": ("Riode Core", "assets/js/frontend.js", "1.6.26", "1.6.27"),
    "uroan-core": ("Uroan Core", "assets/js/main.js", "1.4.4", "1.4.5"),
    "emerce-core": ("Emerce Core", "assets/js/main.js", "1.8", "1.8.1"),
    "traveler-code": ("Traveler Code", "assets/js/traveler-front.js", "3.1.1", "3.1.2"),
}
TITLE, ASSET, V_VULN, V_FIXED = PRODUCTS[SLUG]
VERSION = V_VULN if VULN else V_FIXED
BASE = "/wp-content/plugins/%s/" % SLUG


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _home(self):
        tags = '<script src="%sassets/js/swiper.min.js?ver=1.0.1"></script>' % BASE
        if VARIANT != "libs":
            tags += '<script src="%s%s?ver=%s"></script>' % (BASE, ASSET, VERSION)
        return ('<html><head><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
                '%s</head><body>Shop</body></html>') % tags

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == BASE + "readme.txt" and VARIANT not in ("assets", "libs"):
            title = "Some Other Plugin" if VARIANT == "other" else TITLE
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, VERSION), "text/plain")
        if path == "/" and VARIANT != "other":
            return self._send(200, self._home())
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
