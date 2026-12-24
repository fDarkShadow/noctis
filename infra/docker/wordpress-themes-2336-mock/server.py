#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static pages only).

WPT_PRODUCT: academist | savory | inset | jannah
WPT_VERSION: overrides the version of the mode
WPT_MODE:    vuln (last affected version) | patched (first version above the affected range)
WPT_VARIANT: "" | other (same path, another theme)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product (slug) -> (theme name, last affected version, first version above the range, vendor)
THEMES = {
    "academist": ("Academist", "1.13", "1.3", "Elated Themes"),
    "savory": ("Savory", "2.5", "2.6", "Elated Themes"),
    "inset": ("Inset", "1.18.0", "1.18.1", "AncoraThemes"),
    "jannah": ("Jannah", "7.6.0", "7.6.1", "TieLabs"),
}
SLUG = os.environ.get("WPT_PRODUCT", "academist")
NAME, LAST, NEXT, VENDOR = THEMES[SLUG]
VERSION = os.environ.get("WPT_VERSION") or (LAST if os.environ.get("WPT_MODE", "patched") == "vuln" else NEXT)
if os.environ.get("WPT_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
PATH = "%s/wp-content/themes/%s/style.css" % (os.environ.get("WPT_PREFIX", ""), SLUG)
CSS = "/*\n  Theme Name: %s\n  Author: %s\n  Version: %s\n*/\n" % (NAME, VENDOR, VERSION)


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
