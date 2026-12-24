#!/usr/bin/env python3
"""Version files (theme style.css, plugin readme.txt) of WordPress components (static pages only).

WPT_PRODUCT: ziston | translatepress-multilingual | crafti | spin | triple-seven
WPT_MODE:    vuln (last affected version) | patched (first unaffected version)
WPT_VARIANT: "" | other (same path, another product)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# slug -> (kind, name, last affected version, first unaffected version)
PRODUCTS = {
    "ziston": ("theme", "Ziston", "1.4.4", "1.4.5"),
    "translatepress-multilingual": ("plugin", "Translate Multilingual sites - TranslatePress", "2.10.2", "2.10.3"),
    "crafti": ("theme", "Crafti", "1.12", "1.13"),
    "spin": ("theme", "Spin", "1.8", "1.9"),
    "triple-seven": ("theme", "777", "1.3", "1.4"),
}
SLUG = os.environ.get("WPT_PRODUCT", "ziston")
KIND, NAME, LAST, NEXT = PRODUCTS[SLUG]
VERSION = LAST if os.environ.get("WPT_MODE", "patched") == "vuln" else NEXT
if os.environ.get("WPT_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
PREFIX = os.environ.get("WPT_PREFIX", "")
if KIND == "theme":
    PATH = "%s/wp-content/themes/%s/style.css" % (PREFIX, SLUG)
    BODY = "/*\n  Theme Name: %s\n  Author: Example\n  Version: %s\n*/\n" % (NAME, VERSION)
else:
    PATH = "%s/wp-content/plugins/%s/readme.txt" % (PREFIX, SLUG)
    BODY = "=== %s ===\nContributors: example\nStable tag: %s\n\n== Description ==\n" % (NAME, VERSION)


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
