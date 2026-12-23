#!/usr/bin/env python3
"""Version files of commercial WordPress themes and of the User Registration Stripe add-on.

LOT353_PRODUCT: mildhill | micdrop | reina | laurits | stripe
LOT353_MODE:    vuln | patched
LOT353_VARIANT: "" | other (same paths, another product) | assets (no readme) | libs (embedded library only)
LOT353_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("LOT353_PRODUCT", "mildhill")
VULN = os.environ.get("LOT353_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT353_VARIANT", "")
PREFIX = os.environ.get("LOT353_PREFIX", "")

# product -> (vulnerable version, fixed version)
VERSIONS = {"mildhill": ("1.5", "1.6"), "micdrop": ("1.3.1", "1.4"), "reina": ("2.1", "2.2"),
            "laurits": ("1.5.1", "1.5.2"), "stripe": ("1.3.14", "1.3.15")}
VERSION = VERSIONS[PRODUCT][0 if VULN else 1]


def files():
    if PRODUCT != "stripe":
        name = "Twenty Twenty-Four" if VARIANT == "other" else PRODUCT.capitalize()
        css = "/*\nTheme Name: %s\nAuthor: Example\nVersion: %s\n*/\n" % (name, VERSION)
        return {"/wp-content/themes/%s/style.css" % PRODUCT: css}
    base = "/wp-content/plugins/user-registration-stripe/"
    if VARIANT == "libs":
        return {"/": '<html><script src="%sassets/js/select2/select2.min.js?ver=1.0.0"></script></html>' % base}
    if VARIANT == "other":
        return {base + "readme.txt": "=== Another Plugin ===\nStable tag: %s\n" % VERSION}
    if VARIANT == "assets":
        return {"/": '<html><script src="%sassets/js/swiper/swiper.min.js?ver=8.0.0"></script>'
                     '<script src="%sassets/js/user-registration-stripe.min.js?ver=%s"></script></html>'
                     % (base, base, VERSION)}
    return {base + "readme.txt": "=== User Registration Stripe ===\nStable tag: %s\n\n== Changelog ==\n\n"
                                 "= %s - 01/01/2026 =\n* 4.0.0 compatibility added.\n" % (VERSION, VERSION)}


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
