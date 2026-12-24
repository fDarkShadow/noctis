#!/usr/bin/env python3
"""style.css of the Karzo, Greenify and Leblix WordPress themes (static pages only).

KGL_PRODUCT: karzo | greenify | leblix
KGL_MODE:    vuln (highest affected version) | patched (first version outside the range)
KGL_VARIANT: "" | other (same path, another theme) | starred (" * " header lines)
KGL_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# slug -> (theme name, highest affected version, first version outside the range)
THEMES = {"karzo": ("Karzo", "2.5", "2.6"), "greenify": ("Greenify", "2.2", "2.3"), "leblix": ("Leblix", "2.4", "2.5")}

PRODUCT = os.environ.get("KGL_PRODUCT", "karzo")
NAME, AFFECTED, FIXED = THEMES[PRODUCT]
VERSION = AFFECTED if os.environ.get("KGL_MODE", "patched") == "vuln" else FIXED
VARIANT = os.environ.get("KGL_VARIANT", "")
PREFIX = os.environ.get("KGL_PREFIX", "")
PATH = PREFIX + "/wp-content/themes/%s/style.css" % PRODUCT


def style():
    name = "Twenty Twenty-Four" if VARIANT == "other" else NAME
    if VARIANT == "starred":
        return "/**\n * Theme Name: %s\n * Version: %s\n */\n" % (name, VERSION)
    return "/*\nTheme Name: %s\nAuthor: Example\nVersion: %s\n*/\n" % (name, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path.split("?", 1)[0] == PATH
        data = (style() if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/css" if found else "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
