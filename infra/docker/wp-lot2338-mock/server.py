#!/usr/bin/env python3
# WordPress sites carrying one of the themes of CVE-2025-67616/67920/67934/67935/67936.
# MOCK_PRODUCT selects the slug. MOCK_MODE: vuln (last affected version) or patched (first version outside the range).
# MOCK_VARIANT: other serves another theme of the same author under the same path, vendor the same theme name by another author.
# MOCK_PREFIX: sub-directory install.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "mella")
MODE = os.environ.get("MOCK_MODE", "patched")
OTHER = os.environ.get("MOCK_VARIANT", "") == "other"
PREFIX = os.environ.get("MOCK_PREFIX", "")

KIND, TITLE, VENDOR, BAD, GOOD = {
    "mella": ("theme", "Mella", "BZOTheme", "1.2.29", "1.2.30"),
    "neoocular": ("theme", "Neo Ocular", "Elated-Themes", "1.1.1", "1.2"),
    "wellspring": ("theme", "Wellspring", "Mikado-Themes", "2.7.1", "2.8"),
    "optimizewp": ("theme", "Optimize", "Mikado-Themes", "2.3", "2.4"),
    "curly": ("theme", "Curly", "Mikado-Themes", "3.2", "3.3"),
}[PRODUCT]
VERSION = GOOD if MODE == "patched" else BAD
if OTHER:
    TITLE = "Some Other Product"
elif os.environ.get("MOCK_VARIANT", "") == "vendor":
    VENDOR = "Somebody"


def body():
    if KIND == "theme":
        return f"/*\nTheme Name: {TITLE}\nAuthor: {VENDOR}\nVersion: {VERSION}\nText Domain: {PRODUCT}\n*/\n"
    return f"=== {TITLE} ===\nContributors: x\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Update.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        folder, name = ("themes", "style.css") if KIND == "theme" else ("plugins", "readme.txt")
        hit = urlsplit(self.path).path == f"{PREFIX}/wp-content/{folder}/{PRODUCT}/{name}"
        data = (body() if hit else "Not found").encode()
        self.send_response(200 if hit else 404)
        self.send_header("Content-Type", "text/css" if hit and KIND == "theme" else "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
