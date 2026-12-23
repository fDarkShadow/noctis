#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static pages only).

WPT_PRODUCT: pressmart | alukas | konsept | hiroshi | singlemalt
WPT_MODE:    vuln (last affected version) | patched (next version)
WPT_VARIANT: "" | other (same path, another theme)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product (slug) -> (theme name, last affected version, first fixed version)
THEMES = {
    "pressmart": ("PressMart", "1.2.26", "1.2.27"),
    "alukas": ("Alukas", "2.9.9", "3.0.0"),
    "konsept": ("Konsept", "1.9", "2.0"),
    "hiroshi": ("Hiroshi", "1.5.1", "1.6"),
    "singlemalt": ("SingleMalt", "1.5", "1.6"),
}
SLUG = os.environ.get("WPT_PRODUCT", "pressmart")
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
