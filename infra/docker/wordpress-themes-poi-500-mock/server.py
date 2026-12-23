#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static pages only).

WPT_PRODUCT: splendour | stargaze | tipsy | wine-house | yacht-rental
WPT_MODE:    vuln (last affected version) | patched (next version)
WPT_VARIANT: "" | other (same path, another theme)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product (slug) -> (theme name, last affected version, next version)
THEMES = {
    "splendour": ("Splendour", "1.23", "1.24"),
    "stargaze": ("Stargaze", "1.10", "1.11"),
    "tipsy": ("Tipsy", "1.6", "1.7"),
    "wine-house": ("Wine House", "3.20", "3.21"),
    "yacht-rental": ("Yacht Rental", "2.6", "2.7"),
}
SLUG = os.environ.get("WPT_PRODUCT", "splendour")
NAME, LAST, NEXT = THEMES[SLUG]
VERSION = LAST if os.environ.get("WPT_MODE", "patched") == "vuln" else NEXT
if os.environ.get("WPT_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
PATH = "%s/wp-content/themes/%s/style.css" % (os.environ.get("WPT_PREFIX", ""), SLUG)
CSS = "/*\n  Theme Name: %s\n  Author: Example\n  Version: %s\n*/\n" % (NAME, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == PATH
        body = (CSS if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/css" if found else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
