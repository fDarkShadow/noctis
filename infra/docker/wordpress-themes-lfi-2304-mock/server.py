#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static file only).

LFI2304_PRODUCT: gardis | femme | athens | amuli | networker
LFI2304_MODE:    vuln | patched
LFI2304_VARIANT: "" | other (same path, another theme)
LFI2304_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("LFI2304_PRODUCT", "gardis")
VULN = os.environ.get("LFI2304_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LFI2304_VARIANT", "")
PREFIX = os.environ.get("LFI2304_PREFIX", "")

# product -> (vulnerable version, fixed or first out-of-range version)
VERSIONS = {"gardis": ("1.2.13", "1.2.14"), "femme": ("1.3.11", "1.3.12"), "athens": ("1.1.6", "1.1.7"), "amuli": ("2.3.0", "2.3.1"), "networker": ("1.2.0", "1.2.2")}
# product -> (theme directory, Theme Name)
THEMES = {"gardis": ("gardis", "Gardis"), "femme": ("femme", "Femme"), "athens": ("athens", "Athens"), "amuli": ("amuli", "Amuli"), "networker": ("networker", "Networker")}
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
