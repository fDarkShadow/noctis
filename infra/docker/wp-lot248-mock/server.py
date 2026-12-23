#!/usr/bin/env python3
"""Readme files of four WordPress plugins (CVE-2026-125059/126716/82675/119114).

MOCK_PRODUCT: mangboard | megaforms | give | wpfc
LOT248_BUILD: vuln | patched (the fixed release)
MOCK_VARIANT: "other" serves another plugin's readme on the same path
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "give")
VULN = os.environ.get("LOT248_BUILD", "patched") == "vuln"
OTHER = os.environ.get("MOCK_VARIANT") == "other"

# product -> (path, readme head, vulnerable version, fixed version, changelog)
APPS = {
    # Mang Board numbers its changelog with the version of the board engine, not the plugin's
    "mangboard": ("mangboard/readme.txt", "\ufeff=== Mang Board===", "2.4.8", "2.4.9", "= 2.6.0 (%s) ="),
    "megaforms": ("mega-forms/README.txt", "=== Mega Forms \u2013 Drag & Drop Form Builder ===", "1.7.9", "1.8.0", "= %s ="),
    "give": ("give/readme.txt", "=== GiveWP - Donation Plugin and Fundraising Platform ===", "4.17.0", "4.18.0", "= %s: September 23rd, 2026 ="),
    "wpfc": ("wp-fastest-cache/readme.txt", "=== WP Fastest Cache - WordPress Cache Plugin ===", "1.5.4", "1.5.5", "= %s ="),
}
PATH, HEAD, OLD, NEW, ENTRY = APPS[PRODUCT]
VERSION = OLD if VULN else NEW
README = "%s\nContributors: someone\nStable tag: %s\n\n== Changelog ==\n\n%s\n* Changes.\n" % (
    "=== Another Plugin ===" if OTHER else HEAD, VERSION, ENTRY % VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == "/wp-content/plugins/" + PATH
        body = (README if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
