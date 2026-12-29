#!/usr/bin/env python3
"""style.css of commercial WordPress themes (static pages only).

WPT_PRODUCT: remons | north | werkstatt | peakshops | molla
WPT_MODE:    vuln (last affected version) | patched (first version above the affected range)
WPT_VARIANT: "" | other (same path, another theme) | namesake (same theme name, another author)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
WPT_VERSION: overrides the announced version
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product -> (theme directory, theme name, author, last affected version, first version above the range)
THEMES = {
    "remons": ("remons", "Remons", "ovatheme", "1.3.4", "1.3.5"),
    "north": ("north-wp", "North", "fuelthemes", "5.7.5", "5.7.6"),
    "werkstatt": ("werkstatt", "Werkstatt", "fuelthemes", "4.8.2", "4.8.3"),
    "peakshops": ("peakshops", "PeakShops", "fuelthemes", "1.5.8", "1.5.9"),
    "molla": ("molla", "Molla", "D-Themes", "1.5.16", "1.5.17"),
}
PRODUCT = os.environ.get("WPT_PRODUCT", "remons")
SLUG, NAME, VENDOR, LAST, NEXT = THEMES[PRODUCT]
VERSION = LAST if os.environ.get("WPT_MODE", "patched") == "vuln" else NEXT
VERSION = os.environ.get("WPT_VERSION") or VERSION
if os.environ.get("WPT_VARIANT", "") == "other":
    NAME = "Twenty Twenty-Four"
AUTHOR = "Example" if os.environ.get("WPT_VARIANT", "") == "namesake" else VENDOR
PATH = "%s/wp-content/themes/%s/style.css" % (os.environ.get("WPT_PREFIX", ""), SLUG)
CSS = "/*\n  Theme Name: %s\n  Author: %s\n  Version: %s\n*/\n" % (NAME, AUTHOR, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == PATH
        body = (CSS if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/css" if found else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
