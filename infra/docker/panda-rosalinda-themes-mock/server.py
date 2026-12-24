#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static pages only).

WPT_PRODUCT: panda | smartseo | pubzinne | kicker | rosalinda
WPT_MODE:    vuln (last affected version) | patched (first version above the affected range)
WPT_VARIANT: "" | other (same path, another theme) | homonym (same theme name, another vendor)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product (slug) -> (theme name, last affected version, first version above the range)
THEMES = {
    "panda": ("Panda", "1.21", "1.22"),
    "smartseo": ("smart SEO", "2.12", "2.13"),
    "pubzinne": ("Pubzinne", "1.0.12", "1.0.13"),
    "kicker": ("Kicker", "2.2.0", "2.2.1"),
    "rosalinda": ("Rosalinda", "1.2.3", "1.2.4"),
}
SLUG = os.environ.get("WPT_PRODUCT", "panda")
NAME, LAST, NEXT = THEMES[SLUG]
VERSION = LAST if os.environ.get("WPT_MODE", "patched") == "vuln" else NEXT
if os.environ.get("WPT_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
AUTHOR = "Example Studio" if os.environ.get("WPT_VARIANT", "") == "homonym" else "AxiomThemes"
# WPT_DIR: folder name when it differs from the product (smartSEO)
PATH = "%s/wp-content/themes/%s/style.css" % (os.environ.get("WPT_PREFIX", ""), os.environ.get("WPT_DIR", SLUG))
CSS = "/*\n  Theme Name: %s\n  Author: %s\n  Version: %s\n*/\n" % (NAME, AUTHOR, VERSION)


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
