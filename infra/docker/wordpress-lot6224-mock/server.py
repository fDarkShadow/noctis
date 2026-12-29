#!/usr/bin/env python3
"""readme.txt of WordPress extensions (static pages only).

L_PRODUCT: hellofollowers | multisite-clone-duplicator | flexo-posts-manager | nifty-backups | flexoslider
L_MODE:    vuln (last affected release) | patched (first fixed release, or a later number when none is known)
L_VARIANT: "" | other (same path, another product) |
           asset (no readme, plugin asset on the home page) | libs (no readme, bundled libraries only)
L_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# slug -> (name, last affected release, first fixed release, is a theme)
PRODUCTS = {
    "hellofollowers": ("Hello Followers", "2.5", "2.6", False),
    "multisite-clone-duplicator": ("MultiSite Clone Duplicator", "1.5.3", "1.5.4", False),
    "flexo-posts-manager": ("flexo-posts-manager", "1.0001", "1.0002", False),
    "nifty-backups": ("Nifty Backups", "1.08", "1.09", False),
    "flexoslider": ("flexoslider", "1.0004", "1.0005", False),
}
SLUG = os.environ.get("L_PRODUCT", "nifty-backups")
NAME, LAST, FIXED, THEME = PRODUCTS[SLUG]
VERSION = LAST if os.environ.get("L_MODE", "patched") == "vuln" else FIXED
if os.environ.get("L_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
if THEME:
    FILE = "/wp-content/themes/%s/style.css" % SLUG
    BODY = "/*\n  Theme Name: %s\n  Author: Example\n  Version: %s\n*/\n" % (NAME, VERSION)
    TYPE = "text/css"
else:
    FILE = "/wp-content/plugins/%s/readme.txt" % SLUG
    BODY = "=== %s ===\nTested up to: 6.8\nStable tag: %s\n\n== Description ==\n%s for WordPress.\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (NAME, VERSION, NAME, VERSION)
    TYPE = "text/plain"
# Nifty Backups 1.08 ships "Stable tag: trunk": only the changelog heading gives its version.
if SLUG == "nifty-backups" and VERSION == LAST:
    BODY = BODY.replace("Stable tag: %s" % VERSION, "Stable tag: trunk")
PREFIX = os.environ.get("L_PREFIX", "")
PATH = PREFIX + FILE
VARIANT = os.environ.get("L_VARIANT", "")
HOME = None
if VARIANT in ("asset", "libs"):
    base = "%s/wp-content/plugins/%s/assets/" % (PREFIX, SLUG)
    tags = '<script src="%sjs/chart.min.js?ver=2.4.0"></script>' % base
    tags += '<link href="%sfont-awesome/css/font-awesome.min.css?ver=2.0.1">' % base
    if VARIANT == "asset":
        tags += '<link rel="stylesheet" href="%scss/hellofollowers.css?ver=%s">' % (base, VERSION)
    HOME = '<html><head><meta name="generator" content="WordPress 6.8">%s</head><body></body></html>' % tags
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
