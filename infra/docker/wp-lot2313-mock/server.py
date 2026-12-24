#!/usr/bin/env python3
# WordPress sites carrying one of the axiomthemes themes of CVE-2025-53448/53449/53453/58225/58706.
# MOCK_PRODUCT selects the slug. MOCK_MODE: vuln (last affected version) or patched (first version outside the range).
# MOCK_VARIANT: other serves a different theme under the same path, vendor the same name by another author.
# MOCK_PREFIX: sub-directory install.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "rally")
MODE = os.environ.get("MOCK_MODE", "patched")
OTHER = os.environ.get("MOCK_VARIANT", "") == "other"
PREFIX = os.environ.get("MOCK_PREFIX", "")

KIND, TITLE, VENDOR, BAD, GOOD = {
    "rally": ("theme", "Rally", "AxiomThemes", "1.1", "1.2"),
    "convex": ("theme", "Convex", "AxiomThemes", "1.11", "1.12"),
    "hygia": ("theme", "Hygia", "AxiomThemes", "1.16", "1.17"),
    "paragon": ("theme", "Paragon", "AxiomThemes", "1.1", "1.2"),
    "woohoo": ("theme", "Woo Hoo", "AxiomThemes", "1.25", "1.26"),
}[PRODUCT]
VERSION = GOOD if MODE == "patched" else BAD
if OTHER:
    TITLE, VENDOR = "Some Other Product", "Somebody"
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
