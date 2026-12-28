#!/usr/bin/env python3
"""Version files of WordPress extensions (static pages only).

L_PRODUCT: cerato | wptp | cf7ar | enzy | nexforms
L_MODE:    vuln (last affected release) | patched (first fixed release, or a later number when none is known)
L_VARIANT: "" | other (same path, another product) |
           asset (no readme, plugin asset on the home page) | libs (no readme, bundled libraries only)
L_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# key -> (name, path under wp-content, last affected release, first fixed release)
PRODUCTS = {
    "cerato": ("Cerato", "themes/cerato/style.css", "2.2.18", "2.2.19"),
    "wptp": ("WP Tactical Popup", "plugins/wp-tactical-popup/Readme.txt", "1.1", "1.2"),
    "cf7ar": ("CF7 Auto Responder Addon", "plugins/CF7-autoresponder-addon/readme.txt", "2.4", "2.5"),
    "enzy": ("Enzy", "themes/enzy/style.css", "1.6.3", "1.6.4"),
    "nexforms": ("NEX-Forms - Ultimate Form Builder", "plugins/nex-forms-express-wp-form-builder/readme.txt", "8.1", "8.2"),
}
KEY = os.environ.get("L_PRODUCT", "cerato")
NAME, FILE, LAST, FIXED = PRODUCTS[KEY]
VERSION = LAST if os.environ.get("L_MODE", "patched") == "vuln" else FIXED
VARIANT = os.environ.get("L_VARIANT", "")
if VARIANT == "other":
    NAME = "Twenty Twenty-Four"
if FILE.startswith("themes/"):
    BODY = "/*\n  Theme Name: %s\n  Author: Example\n  Version: %s\n*/\n" % (NAME, VERSION)
    TYPE = "text/css"
else:
    BODY = "=== %s ===\nTested up to: 6.8\nStable tag: %s\n\n== Description ==\nA WordPress plugin.\n" % (NAME, VERSION)
    TYPE = "text/plain"
PREFIX = os.environ.get("L_PREFIX", "")
PATH = PREFIX + "/wp-content/" + FILE
HOME = None
if VARIANT in ("asset", "libs"):
    base = PREFIX + "/wp-content/plugins/CF7-autoresponder-addon/assets/"
    tags = '<script src="%sjs/chart.min.js?ver=2.4.0"></script>' % base
    tags += '<script src="%slib/custom-select.js?ver=1.2.1"></script>' % base
    if VARIANT == "asset":
        tags += '<link rel="stylesheet" href="%scss/style.css?ver=%s">' % (base, VERSION)
    HOME = ('<html><head><meta name="generator" content="WordPress 6.8">'
            '<script src="/wp-includes/js/wp-embed.min.js?ver=6.8"></script>%s</head><body></body></html>' % tags)
    PATH = None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == PATH
        text, ctype = BODY, TYPE
        if HOME and self.path == PREFIX + "/":
            found, text, ctype = True, HOME, "text/html"
        body = (text if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", ctype if found else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
