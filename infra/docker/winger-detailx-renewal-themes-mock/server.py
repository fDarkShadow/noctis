#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static pages only).

WPT_PRODUCT: winger | dj-rainflow | detailx | renewal | pinevale
WPT_MODE:    vuln (last affected version) | patched (first version above the affected range)
WPT_VARIANT: "" | other (same path, another theme) | homonym (same theme name, another vendor)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product (slug) -> (theme name, last affected version, first version above the range)
THEMES = {
    "winger": ("Winger", "1.0.16", "1.0.17"),
    "dj-rainflow": ("DJ Rainflow", "1.3.13", "1.3.14"),
    "detailx": ("DetailX", "1.10.0", "1.10.1"),
    "renewal": ("Renewal", "1.2.2", "1.2.3"),
    "pinevale": ("Pinevale", "1.0.14", "1.0.15"),
}
SLUG = os.environ.get("WPT_PRODUCT", "winger")
NAME, LAST, NEXT = THEMES[SLUG]
VERSION = LAST if os.environ.get("WPT_MODE", "patched") == "vuln" else NEXT
if os.environ.get("WPT_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
AUTHOR = "Example Studio" if os.environ.get("WPT_VARIANT", "") == "homonym" else ("axiomthemes" if SLUG in ("renewal", "pinevale") else "AncoraThemes")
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
