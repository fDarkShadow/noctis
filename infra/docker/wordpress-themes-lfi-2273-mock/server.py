#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static file only).

LFI2273_PRODUCT: rozy | ochahouse | oshine | aeroland | brook
LFI2273_MODE:    vuln | patched
LFI2273_VARIANT: "" | other (same path, another theme)
LFI2273_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("LFI2273_PRODUCT", "rozy")
VULN = os.environ.get("LFI2273_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LFI2273_VARIANT", "")
PREFIX = os.environ.get("LFI2273_PREFIX", "")

# product -> (vulnerable version, fixed or first out-of-range version)
VERSIONS = {"rozy": ("1.2.25", "1.2.26"), "ochahouse": ("2.2.8", "2.2.9"), "oshine": ("7.2.7", "7.3.0"), "aeroland": ("1.6.6", "1.6.7"), "brook": ("2.9.0", "2.9.1")}
# product -> (theme directory, Theme Name)
THEMES = {"rozy": ("rozy", "Rozy"), "ochahouse": ("ochahouse", "OchaHouse"), "oshine": ("oshin", "Oshin"), "aeroland": ("aeroland", "AeroLand"), "brook": ("brook", "Brook")}
VERSION = VERSIONS[PRODUCT][0 if VULN else 1]


def files():
    slug, name = THEMES[PRODUCT]
    if VARIANT == "other":
        name = "Twenty Twenty-Four"
    css = "/*\nTheme Name: %s\nAuthor: Example\nVersion: %s\n*/\n" % (name, VERSION)
    return {"/wp-content/themes/%s/style.css" % slug: css}


FILES = files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        body = None
        if path.startswith(PREFIX + "/"):
            body = FILES.get(path[len(PREFIX):])
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
