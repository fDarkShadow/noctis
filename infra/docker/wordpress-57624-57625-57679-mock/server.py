#!/usr/bin/env python3
"""Version files of three WordPress plugins (static pages only).

WPL86_PRODUCT: blocksy-pro | ase-pro | geekybot   WPL86_MODE: vuln | patched
WPL86_VARIANT: "" | other (another product) | assets (no readme)   WPL86_PREFIX: sub-directory
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("WPL86_PRODUCT", "blocksy-pro")
VULN = os.environ.get("WPL86_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPL86_VARIANT", "")
PREFIX = os.environ.get("WPL86_PREFIX", "")

# product -> (slug, readme name, vulnerable version, fixed version, asset)
PRODUCTS = {
    "blocksy-pro": ("blocksy-companion-pro", "Blocksy Companion", "2.1.46", "2.1.47", "static/bundle/main.min.css"),
    "ase-pro": ("admin-site-enhancements-pro", "Admin and Site Enhancements (ASE)", "8.8.5", "8.8.6", "assets/css/public.css"),
    "geekybot": ("geeky-bot", "GeekyBot", "1.2.5", "1.2.6", "includes/css/style.css"),
}
SLUG, NAME, OLD, NEW, ASSET = PRODUCTS[PRODUCT]
VERSION = OLD if VULN else NEW
BASE = "/wp-content/plugins/%s/" % SLUG
if VARIANT == "other":
    # free edition or another plugin, in its own directory
    BASE = "/wp-content/plugins/%s-lite/" % SLUG
    NAME = "Another Plugin"
PAGE = '<html><link rel="stylesheet" href="%s%s%s?ver=%s" /></html>' % (PREFIX, BASE, ASSET, VERSION)
FILES = {"/": PAGE}
if VARIANT != "assets":
    FILES[BASE + "readme.txt"] = "=== %s ===\nStable tag: %s\n" % (NAME, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        body = FILES.get(path[len(PREFIX):]) if path.startswith(PREFIX + "/") else None
        self._send(200 if body is not None else 404, body if body is not None else "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
