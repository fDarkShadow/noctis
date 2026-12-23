#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static file only).

WPPOI_PRODUCT: alloggio | zermatt | fidalgo | neobeat | sante
WPPOI_MODE:    vuln | patched
WPPOI_VARIANT: "" | other (same path, another theme)
WPPOI_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("WPPOI_PRODUCT", "alloggio")
VULN = os.environ.get("WPPOI_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPPOI_VARIANT", "")
PREFIX = os.environ.get("WPPOI_PREFIX", "")

# product -> (vulnerable version, fixed version)
VERSIONS = {"alloggio": ("2.1.2", "2.1.3"), "zermatt": ("1.5", "1.7"), "fidalgo": ("1.2.2", "1.3"), "neobeat": ("1.6", "1.8"), "sante": ("1.5.1", "1.6")}
THEMES = {"alloggio": ("alloggio", "Alloggio"), "zermatt": ("zermatt", "Zermatt"), "fidalgo": ("fidalgo", "Fidalgo"), "neobeat": ("neobeat", "NeoBeat"), "sante": ("sante", "Sante")}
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
