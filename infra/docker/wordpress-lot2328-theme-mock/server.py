#!/usr/bin/env python3
"""Theme stylesheets for the lot 2328 version tests (Xcare, Medizin, Billey, EduMall, Chinchilla).

LOT2328_PRODUCT picks the theme, LOT2328_MODE vuln|patched, LOT2328_VARIANT "other" serves another
theme from the same folder, LOT2328_PREFIX is the WordPress sub-directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# slug: (name, last affected release used by the mock, first release outside the range)
THEMES = {
    "xcare": ("Xcare", "6.4", "6.5"),
    "medizin": ("Medizin", "1.9.6", "1.9.7"),
    "billey": ("Billey", "2.1.5", "2.1.6"),
    "edumall": ("EduMall", "4.4.4", "4.4.5"),
    "chinchilla": ("Chinchilla", "1.16", "1.17"),
}

PRODUCT = os.environ.get("LOT2328_PRODUCT", "xcare")
NAME, AFFECTED, FIXED = THEMES[PRODUCT]
VERSION = AFFECTED if os.environ.get("LOT2328_MODE", "patched") == "vuln" else FIXED
if os.environ.get("LOT2328_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
PATH = os.environ.get("LOT2328_PREFIX", "") + "/wp-content/themes/%s/style.css" % PRODUCT


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == PATH
        body = "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (NAME, VERSION) if found else "Not found"
        data = body.encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/css" if found else "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
