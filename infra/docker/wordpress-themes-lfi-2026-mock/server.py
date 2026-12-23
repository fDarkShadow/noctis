#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static file only).

WPPREM_PRODUCT: listingpro | solene | getaway | aperitif | cleanskin | aalto | uminex | dukamarket | touchup
WPPREM_MODE:    vuln | patched
WPPREM_VARIANT: "" | other (same path, another theme)
WPPREM_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("WPPREM_PRODUCT", "solene")
VULN = os.environ.get("WPPREM_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPPREM_VARIANT", "")
PREFIX = os.environ.get("WPPREM_PREFIX", "")

# product -> (vulnerable version, fixed version)
VERSIONS = {"listingpro": ("2.9.10", "2.9.11"), "solene": ("3.4", "3.4.1"), "getaway": ("1.7", "1.8"),
            "aperitif": ("1.5", "1.6"),
            "cleanskin": ("1.5.0", "1.5.1"), "aalto": ("1.8", "1.8.1"), "uminex": ("1.0.9", "1.0.10"), "dukamarket": ("1.3.0", "1.3.1"), "touchup": ("1.3", "1.4")}
THEMES = {"listingpro": ("listingpro", "Listingpro"), "solene": ("solene", "Solene"),
          "getaway": ("getaway", "Getaway"), "aperitif": ("aperitif", "Aperitif"),
          "cleanskin": ("cleanskin", "CleanSkin"), "aalto": ("aalto", "Aalto"), "uminex": ("uminex", "Uminex"), "dukamarket": ("dukamarket", "DukaMarket"), "touchup": ("touchup", "TouchUp")}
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
