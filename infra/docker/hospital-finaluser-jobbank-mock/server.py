#!/usr/bin/env python3
"""readme.txt / style.css of five commercial WordPress products (static files only).

E2395_PRODUCT: hospital-doctor-directory | final-user | fitness-trainer | jobbank | listihub
E2395_MODE:    vuln (last affected version) | patched (first version above the affected range)
E2395_VARIANT: "" | other (same path, another product)
E2395_BOM:     "1" makes the file start with a UTF-8 byte order mark
E2395_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# slug -> (name, last affected version, first version above the range, is a theme)
PRODUCTS = {
    "hospital-doctor-directory": ("Hospital Doctor Directory", "1.3.9", "1.3.10", False),
    "final-user": ("Final User", "1.2.5", "1.2.6", False),
    "fitness-trainer": ("Fitness Trainer", "1.7.1", "1.7.2", False),
    "jobbank": ("JobBank", "1.2.3", "1.2.4", False),
    "listihub": ("Listihub", "1.0.6", "1.0.7", True),
}
SLUG = os.environ.get("E2395_PRODUCT", "final-user")
NAME, LAST, NEXT, THEME = PRODUCTS[SLUG]
VERSION = LAST if os.environ.get("E2395_MODE", "patched") == "vuln" else NEXT
if os.environ.get("E2395_VARIANT", "") == "other":
    NAME = "Another Product"
PATH = "%s/wp-content/%s/%s/%s" % (
    os.environ.get("E2395_PREFIX", ""), "themes" if THEME else "plugins", SLUG,
    "style.css" if THEME else "readme.txt")
if THEME:
    BODY = "/*\n  Theme Name: %s\n  Version: %s\n*/\n" % (NAME, VERSION)
else:
    BODY = "=== %s ===\nRequires at least: 5.0\nStable tag: %s\n" % (NAME, VERSION)

if os.environ.get("E2395_BOM") == "1":
    BODY = "\ufeff" + BODY


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == PATH
        body = (BODY if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
