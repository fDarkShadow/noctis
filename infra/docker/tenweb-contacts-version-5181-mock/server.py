#!/usr/bin/env python3
"""Plugin readmes read by the CVE-2024-10265, CVE-2024-2112, CVE-2024-6272 and CVE-2024-9607 version tests.

MOCK_PRODUCT: "fm" (Form Maker), "sc" (SpiderContacts), "sf" (10Web Social Post Feed).
MOCK_TITLE: an older readme title of the plugin.
MOCK_MODE: "subdir" serves the plugin under /wordpress, "other" serves another product's readme at the same path.
SpiderContacts and Social Post Feed have no fixed release: the patched image announces the next number.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LOT5181_MODE") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
PRODUCTS = {
    "fm": ("form-maker", "Form Maker by 10Web - Mobile-Friendly Drag & Drop Contact Form Builder", "1.15.22", "1.15.31"),
    "sc": ("spider-contacts", "SpiderContacts", "1.1.7", "1.1.8"),
    "sf": ("wd-facebook-feed", "10Web Social Post Feed", "1.2.9", "1.2.10"),
}
SLUG, TITLE, OLD, NEW = PRODUCTS[os.environ.get("MOCK_PRODUCT", "fm")]
VERSION = OLD if VULN else NEW
TITLE = os.environ.get("MOCK_TITLE", TITLE)
if MODE == "other":
    TITLE, VERSION = "Another Plugin", "1.0"
README = f"=== {TITLE} ===\nContributors: webdorado,10web\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Fixed: release.\n"
PATH = ("/wordpress" if MODE == "subdir" else "") + f"/wp-content/plugins/{SLUG}/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, body = (200, README) if self.path == PATH else (404, "Not found")
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
