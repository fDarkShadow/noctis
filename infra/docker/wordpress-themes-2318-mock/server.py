#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static pages only).

WPT_PRODUCT: legacy | algenix | towny | alright | good-mood
WPT_MODE:    vuln (last affected version) | patched (first version above the affected range)
WPT_VARIANT: "" | other (same path, another theme) | homonym (same theme name, another vendor)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product (slug) -> (theme name, last affected version, first version above the range)
THEMES = {
    "legacy": ("Legacy", "1.9", "1.10"),
    "algenix": ("Algenix", "1.0", "1.1"),
    "towny": ("Towny", "1.16", "1.17"),
    "alright": ("Alright", "1.6.1", "1.6.2"),
    "good-mood": ("Good Mood", "1.16", "1.17"),
}
SLUG = os.environ.get("WPT_PRODUCT", "legacy")
NAME, LAST, NEXT = THEMES[SLUG]
VERSION = LAST if os.environ.get("WPT_MODE", "patched") == "vuln" else NEXT
if os.environ.get("WPT_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
AUTHOR = "Example Studio" if os.environ.get("WPT_VARIANT", "") == "homonym" else "AxiomThemes"
PATH = "%s/wp-content/themes/%s/style.css" % (os.environ.get("WPT_PREFIX", ""), SLUG)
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
