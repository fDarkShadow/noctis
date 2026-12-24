#!/usr/bin/env python3
# WordPress sites carrying one of the themes or the plugin of CVE-2025-25172/26592/26985/26986/27010.
# MOCK_PRODUCT selects the slug. MOCK_MODE: vuln or patched (first version outside the range).
# MOCK_VARIANT=other serves a different theme or plugin under the same path, vendor the same name by another author. MOCK_PREFIX: sub-directory install.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "pearl")
MODE = os.environ.get("MOCK_MODE", "patched")
OTHER = os.environ.get("MOCK_VARIANT", "") == "other"
PREFIX = os.environ.get("MOCK_PREFIX", "")

KIND, TITLE, VENDOR, BAD, GOOD = {
    "vidmov": ("theme", "VidMov", "BeeTeam368", "1.9.4", "1.9.5"),
    "lab": ("theme", "Lab", "AxiomThemes", "1.0.0", "1.0.1"),
    "pearl": ("theme", "Pearl", "Stylemix", "3.4.7", "3.4.8"),
    "tastyc": ("theme", "Tastyc", "bslthemes", "2.5.1", "2.5.2"),
    "majestic-support": ("plugin", "Majestic Support - Help Desk Plugin", "Majestic Support", "1.0.6", "1.0.7"),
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
