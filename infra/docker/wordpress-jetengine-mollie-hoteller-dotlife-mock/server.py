#!/usr/bin/env python3
"""Version files of WordPress products (static only).

WPL6255_PRODUCT: mollie | hoteller | dotlife | jetengine
WPL6255_MODE:    vuln | patched
WPL6255_VARIANT: "" | other (same path or another slug, another product) |
                 libs (jetengine: only a bundled library asset)
WPL6255_PREFIX:  WordPress sub-directory, e.g. /blog
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

PRODUCT = os.environ.get("WPL6255_PRODUCT", "mollie")
VULN = os.environ.get("WPL6255_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPL6255_VARIANT", "")
PREFIX = os.environ.get("WPL6255_PREFIX", "")

# product -> (vulnerable version, fixed version, announced name)
PRODUCTS = {
    "mollie": ("8.1.1", "8.1.2", "Mollie Payments for WooCommerce"),
    "hoteller": ("6.8.8", "6.8.9", "Hoteller"),
    "dotlife": ("4.9.4", "4.9.5", "DotLife"),
    "jetengine": ("3.8.0", "3.8.1", "JetEngine"),
}
VULN_V, FIXED_V, NAME = PRODUCTS[PRODUCT]
VERSION = VULN_V if VULN else FIXED_V
if VARIANT == "other":
    NAME = "Twenty Twenty-Four"

if PRODUCT == "mollie":
    PATH = "/wp-content/plugins/mollie-payments-for-woocommerce/readme.txt"
    BODY = "=== %s ===\nStable tag: %s\n" % (NAME, VERSION)
    CTYPE = "text/plain; charset=utf-8"
elif PRODUCT == "jetengine":
    PATH = "/"
    slug = "jet-engine-addon" if VARIANT == "other" else "jet-engine"
    asset = "lib/swiper/swiper.min.js?ver=3.0.0" if VARIANT == "libs" else "js/frontend.js?ver=" + VERSION
    BODY = '<html><head><script src="/wp-content/plugins/%s/assets/%s"></script></head><body></body></html>' % (slug, asset)
    CTYPE = "text/html"
else:
    PATH = "/wp-content/themes/%s/style.css" % PRODUCT
    BODY = "/*\nTheme Name: %s\nAuthor: ThemeGoods\nVersion: %s\n*/\n" % (NAME, VERSION)
    CTYPE = "text/css"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = urlsplit(self.path).path == PREFIX + PATH
        data = (BODY if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", CTYPE if found else "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
