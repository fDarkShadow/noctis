#!/usr/bin/env python3
"""Version files of five WordPress components (static pages only).

WPCB_PRODUCT: cardea | volos | kaven | teoro | tailored-tools
WPCB_MODE:    vuln | patched
WPCB_VARIANT: "" | other (same paths, another product)
WPCB_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("WPCB_PRODUCT", "cardea")
VULN = os.environ.get("WPCB_MODE", "patched") == "vuln"
OTHER = os.environ.get("WPCB_VARIANT", "") == "other"
PREFIX = os.environ.get("WPCB_PREFIX", "")

# product -> (last vulnerable version, first release outside the range)
VERSIONS = {"cardea": ("2.3", "2.4"), "volos": ("1.2", "1.3"), "kaven": ("1.2", "1.3"),
            "teoro": ("1.1", "1.2"), "tailored-tools": ("3.0.3", "3.0.5")}
VERSION = VERSIONS[PRODUCT][0 if VULN else 1]


def files():
    if PRODUCT == "tailored-tools":
        name = "Other Tools" if OTHER else "Tailored Tools"
        readme = "=== %s ===\nContributors:\t\ttailoredweb, ajferg\nStable tag:\t\t\t%s\n" % (name, VERSION)
        return {"/wp-content/plugins/tailored-tools/readme.txt": readme}
    slug = PRODUCT + "-wp"
    name = "Twenty Twenty-Four" if OTHER else PRODUCT.capitalize() + " WP"
    css = "/*\nTheme Name: %s\nAuthor: CocoBasic\nRequires PHP: 8.4\nVersion: %s\nText Domain: %s\n*/\n" % (name, VERSION, slug)
    return {"/wp-content/themes/%s/style.css" % slug: css}


FILES = files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        body = FILES.get(path[len(PREFIX):]) if path.startswith(PREFIX + "/") else None
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
