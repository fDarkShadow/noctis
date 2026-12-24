#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static pages only).

WPT_PRODUCT: gecko | charity-is-hope | frappe | issabella | freeagent
WPT_MODE:    vuln (last affected version) | patched (first version above the affected range)
WPT_VARIANT: "" | other (same path, another theme) | namesake (same theme name, another author)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product (slug) -> (theme name, author, last affected version, first version above the range)
THEMES = {
    "gecko": ("Gecko", "JanStudio", "1.9.8", "1.9.9"),
    "charity-is-hope": ("Hope", "ThemeREX", "3.0.0", "3.0.1"),
    "frappe": ("Frappé", "Elated-Themes", "1.8", "1.9"),
    "issabella": ("Issabella", "jwsthemes", "1.1.2", "1.1.3"),
    "freeagent": ("FreeAgent", "jwsthemes", "2.1.2", "2.1.3"),
}
SLUG = os.environ.get("WPT_PRODUCT", "gecko")
NAME, VENDOR, LAST, NEXT = THEMES[SLUG]
VERSION = LAST if os.environ.get("WPT_MODE", "patched") == "vuln" else NEXT
if os.environ.get("WPT_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
AUTHOR = "Example" if os.environ.get("WPT_VARIANT", "") == "namesake" else VENDOR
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
