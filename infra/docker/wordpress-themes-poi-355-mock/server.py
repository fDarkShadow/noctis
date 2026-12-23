#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static pages only).

WPT_PRODUCT: leonie | esmee | behold | valeska | ailab
WPT_MODE:    vuln (last affected version) | patched (next version)
WPT_VARIANT: "" | other (same path, another theme)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product -> (slug, theme name, last affected version, next version)
THEMES = {
    "leonie": ("leonie", "Leonie", "1.2.1", "1.3"),
    "esmee": ("esmee", "Esmée", "1.4", "1.4.1"),
    "behold": ("behold", "Behold", "1.5", "1.5.1"),
    "valeska": ("valeska", "Valeska", "1.2.2", "1.2.3"),
    "ailab": ("ailab", "AI Lab", "5.4.1", "5.4.2"),
}
SLUG, NAME, LAST, NEXT = THEMES[os.environ.get("WPT_PRODUCT", "leonie")]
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
        self.send_header("Content-Type", "text/css; charset=utf-8" if found else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
