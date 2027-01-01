#!/usr/bin/env python3
"""Version files of WordPress products (static only).

WPL_PRODUCT: urna | cozystay | patiotime | photography | docket | car-repair-services
WPL_MODE:    vuln | patched
WPL_VARIANT: "" | other (same path, another product) |
             foundry (The Theme Foundry's own "Photography" theme)
WPL_PREFIX:  WordPress sub-directory, e.g. /blog
WPL_VERSION: announced version, when a test needs another range than the default
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("WPL_PRODUCT", "urna")
VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPL_VARIANT", "")
PREFIX = os.environ.get("WPL_PREFIX", "")

# product -> (vulnerable version, fixed version, announced name)
PRODUCTS = {
    "urna": ("2.5.12", "2.5.13", "Urna"),
    "cozystay": ("1.9.0", "1.9.1", "CozyStay"),
    "patiotime": ("2.0.0", "2.1.0", "PatioTime"),
    "photography": ("7.7.4", "7.7.5", "Photography"),
    "docket": ("24.07.03", "24.07.04", "Docket Cache"),
    "car-repair-services": ("5.0", "5.1", "Car Repair Services"),
}
VULN_V, FIXED_V, NAME = PRODUCTS[PRODUCT]
VERSION = os.environ.get("WPL_VERSION") or (VULN_V if VULN else FIXED_V)
if VARIANT == "other":
    NAME = "Twenty Twenty-Four"

if PRODUCT == "docket":
    PATH = "/wp-content/plugins/docket-cache/readme.txt"
    BODY = "=== %s - Object Cache Accelerator ===\nStable tag: %s\n" % (NAME, VERSION)
else:
    PATH = "/wp-content/themes/%s/style.css" % PRODUCT
    AUTHOR = "Thembay" if PRODUCT == "urna" and VARIANT != "other" else "Example"
    if VARIANT == "foundry":
        AUTHOR, VERSION = "The Theme Foundry", "1.2"
    BODY = "/*\nTheme Name: %s\nAuthor: %s\nVersion: %s\n*/\n" % (NAME, AUTHOR, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path.split("?", 1)[0] == PREFIX + PATH
        data = (BODY if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
