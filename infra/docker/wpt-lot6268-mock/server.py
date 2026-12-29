#!/usr/bin/env python3
"""WordPress mock for Fitness Zone, Kids Zone, Aardvark, DesignThemes Core Features and TableOn.

LOT6268_PRODUCT: the theme or plugin folder name
LOT6268_MODE: vuln | patched
LOT6268_VARIANT: "" | other (unrelated catch-all server) | asset (no readme, version on an asset) |
                 libs (no readme, only bundled library assets)
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCTS = {
    "fitnesszone": ("theme", "Fitness Zone", "6.0", "6.1"),
    "kidszone": ("theme", "Kids Zone", "6.9", "7.0"),
    "aardvark": ("theme", "Aardvark", "4.6.3", "4.6.5"),
    "designthemes-core-features": ("dt", "DesignThemes Core Features Plugin", "2.3", "2.4"),
    "posts-table-filterable": ("readme", "TableOn - WordPress Posts Table Filterable", "1.0.4.2", "1.0.4.3"),
}
SLUG = os.environ.get("LOT6268_PRODUCT", "aardvark")
KIND, TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[SLUG]
VERSION = VULN_VERSION if os.environ.get("LOT6268_MODE", "patched") == "vuln" else FIXED_VERSION
VARIANT = os.environ.get("LOT6268_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "other":
            # Unrelated server that echoes every request and answers 200 everywhere.
            self._send(200, "<html><title>Portal</title><body>" + self.path + "</body></html>")
        elif KIND == "theme" and path == f"/wp-content/themes/{SLUG}/style.css":
            self._send(200, f"/*\nTheme Name: {TITLE}\nVersion: {VERSION}\n*/\n", "text/css")
        elif KIND != "theme" and not VARIANT and path == f"/wp-content/plugins/{SLUG}/readme.txt":
            self._send(200, f"=== {TITLE} ===\nStable tag: {VERSION}\n", "text/plain")
        elif KIND == "dt" and VARIANT and path == "/":
            base = f"/wp-content/plugins/{SLUG}"
            links = f'<script src="{base}/js/jquery.nicescroll.js?ver=2.0"></script>'
            # Placeholder and timestamp numbers on the plugin's own files are not its version.
            links += f'<script src="{base}/js/shortcodes.js?ver=1.0"></script>'
            links += f'<script src="{base}/js/public.js?ver=1.0.1700000000"></script>'
            if VARIANT == "asset":
                links += f'<link rel="stylesheet" href="{base}/css/front.css?ver={VERSION}" />'
            self._send(200, f'<html><head><meta name="generator" content="WordPress 6.8.2" />{links}</head></html>')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
