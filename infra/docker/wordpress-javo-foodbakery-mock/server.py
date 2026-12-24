#!/usr/bin/env python3
"""Version files of the Javo Core and WP Foodbakery WordPress plugins (static pages only).

WPL2012_PRODUCT: javo | foodbakery   WPL2012_VERSION: announced version
WPL2012_VARIANT: "" | assets (no readme) | static (no readme, placeholder ?ver=1.0.0 only) | other (another plugin) | core (only the WordPress version on the asset)
| library (no readme, only a bundled library with its own four-part version)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCTS = {
    "javo": ("javo-core", "Javo Core", "assets/css/javo-core.css"),
    "foodbakery": ("wp-foodbakery", "WP Foodbakery", "assets/frontend/css/foodbakery.css"),
}
SLUG, NAME, ASSET = PRODUCTS[os.environ.get("WPL2012_PRODUCT", "javo")]
VERSION = os.environ.get("WPL2012_VERSION", "9.9.9")
VARIANT = os.environ.get("WPL2012_VARIANT", "")
if VARIANT == "other":
    SLUG, NAME = SLUG + "-addon", "Another Plugin"
BASE = "/wp-content/plugins/%s/" % SLUG
CORE = VERSION if VARIANT == "core" else "6.7.1"
PAGE = ('<html><meta name="generator" content="WordPress %s" />'
        '<script src="/wp-includes/js/jquery/jquery-migrate.min.js?ver=%s"></script>'
        '<link rel="stylesheet" href="%s%s?ver=%s" />'
        '<script src="%sassets/swiper/swiper.min.js?ver=2.0.0"></script>'
        '<script src="%sassets/js/helper.js?ver=1.0.0"></script></html>') % (CORE, CORE, BASE, ASSET, VERSION, BASE, BASE)
if VARIANT == "library":
    PAGE = '<html><script src="%sassets/js/sticky-kit.min.js?ver=1.1.3.0"></script></html>' % BASE
if VARIANT == "static":
    PAGE = '<html><script src="%sassets/js/foodbakery-functions.js?ver=1.0.0"></script></html>' % BASE
FILES = {"/": PAGE}
if VARIANT not in ("assets", "core", "static", "library"):
    FILES[BASE + "readme.txt"] = "=== %s ===\nStable tag: %s\n" % (NAME, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = FILES.get(self.path.split("?", 1)[0])
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
