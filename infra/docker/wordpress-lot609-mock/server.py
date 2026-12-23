#!/usr/bin/env python3
"""style.css / readme.txt of commercial WordPress themes and one plugin (static files only).
L609_PRODUCT: geya | neuronet | joly | age   L609_MODE: vuln (affected) | patched (next version)
L609_VARIANT: "" | other (same path, another product)   L609_PREFIX: WordPress sub-directory"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product -> (path, name, affected version, next version)
PRODUCTS = {
    "geya": ("/wp-content/themes/geya/style.css", "Geya", "1.15", "1.16"),
    "neuronet": ("/wp-content/themes/neuronet/style.css", "Neuronet", "1.13.0", "1.14.0"),
    "joly": ("/wp-content/themes/joly/style.css", "Joly", "1.22.0", "1.23.0"),
    "age": ("/wp-content/plugins/age-restriction/readme.txt", "Age Verification / Restriction", "3.0.2", "3.0.3"),
}
PRODUCT = os.environ.get("L609_PRODUCT", "geya")
PATH, NAME, LAST, NEXT = PRODUCTS[PRODUCT]
VERSION = LAST if os.environ.get("L609_MODE", "patched") == "vuln" else NEXT
if os.environ.get("L609_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
if PRODUCT == "age":
    BODY = "=== %s ===\nStable tag: %s\n" % (NAME, VERSION)
else:
    BODY = "/*\n  Theme Name: %s\n  Author: Example\n  Version: %s\n*/\n" % (NAME, VERSION)
PATH = os.environ.get("L609_PREFIX", "") + PATH


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == PATH:
            self._send(200, BODY, "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
