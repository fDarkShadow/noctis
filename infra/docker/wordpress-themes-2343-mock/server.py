#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static pages only).

WPT_PRODUCT: barberry | bajaar | search-and-go | pippo | hyori
WPT_MODE:    vuln (last affected version) | patched (first version above the affected range)
WPT_VARIANT: "" | other (same path, another theme) | child (child theme copied into the folder)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product (slug) -> (theme name, last affected version, first version above the range)
THEMES = {
    "barberry": ("Barberry", "2.9.9.87", "2.9.9.88"),
    "bajaar": ("Bajaar", "2.1.0", "2.1.1"),
    "search-and-go": ("Search & Go", "2.8", "2.8.1"),
    "pippo": ("Pippo", "1.2.3", "1.2.4"),
    "hyori": ("Hyori", "1.3.6", "1.3.7"),
}
SLUG = os.environ.get("WPT_PRODUCT", "barberry")
NAME, LAST, NEXT = THEMES[SLUG]
VERSION = LAST if os.environ.get("WPT_MODE", "patched") == "vuln" else NEXT
VARIANT = os.environ.get("WPT_VARIANT", "")
if VARIANT == "other":
    NAME = "Twenty Twenty-Four"
elif VARIANT == "child":
    NAME = NAME + " - Child Theme"
PATH = "%s/wp-content/themes/%s/style.css" % (os.environ.get("WPT_PREFIX", ""), SLUG)
CSS = "/*\r\n  Theme Name: %s\r\n  Version: %s\r\n*/\r\n" % (NAME, VERSION)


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
