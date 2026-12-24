#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static pages only).

WPT_PRODUCT: fermentio | unitravel | takeout | videopro | critique
WPT_MODE:    vuln (last affected version) | patched (first version above the affected range)
WPT_VARIANT: "" | other (same path, another theme)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
WPT_VERSION: overrides the announced version
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product (slug) -> (theme name, last affected version, first version above the range)
THEMES = {
    "fermentio": ("Fermentio", "1.5.0", "1.5.1"),
    "unitravel": ("UniTravel", "1.4.2", "1.4.3"),
    "takeout": ("Takeout", "1.3.0", "1.3.1"),
    "videopro": ("VideoPro", "2.3.8.1", "2.3.8.2"),
    "critique": ("Critique", "1.17", "1.18"),
}
SLUG = os.environ.get("WPT_PRODUCT", "fermentio")
NAME, LAST, NEXT = THEMES[SLUG]
VERSION = LAST if os.environ.get("WPT_MODE", "patched") == "vuln" else NEXT
VERSION = os.environ.get("WPT_VERSION") or VERSION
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
