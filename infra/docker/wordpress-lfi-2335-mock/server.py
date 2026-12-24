#!/usr/bin/env python3
"""Version markers of commercial WordPress products (static pages only).

WPL_PRODUCT: famita | itok | grevo | houzez | thegem-elements
WPL_MODE:    vuln (last affected version) | patched (first version above the affected range)
WPL_VARIANT: "" | other (same path, another product) | assets (no readme, plugin asset on the home page)
             | libs (no readme, only bundled libraries on the home page)
             | core (no readme, plugin asset carrying a WordPress version)
             | mixed (no readme, an old and a fixed number on the plugin's assets)
WPL_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# slug -> (name, last affected version, first version above the range)
PRODUCTS = {
    "famita": ("Famita", "1.54", "1.55"),
    "itok": ("ITok", "1.1.42", "1.1.43"),
    "grevo": ("Grevo", "2.4", "2.5"),
    "houzez": ("Houzez", "4.1.9", "4.2.0"),
    "thegem-elements": ("TheGem Theme Elements (for WPBakery)", "5.10.5.1", "5.10.5.2"),
}
SLUG = os.environ.get("WPL_PRODUCT", "famita")
NAME, LAST, NEXT = PRODUCTS[SLUG]
VERSION = LAST if os.environ.get("WPL_MODE", "patched") == "vuln" else NEXT
VARIANT = os.environ.get("WPL_VARIANT", "")
PREFIX = os.environ.get("WPL_PREFIX", "")
if VARIANT == "other":
    NAME = "Twenty Twenty-Four"

PAGES = {}
if SLUG == "thegem-elements":
    base = "%s/wp-content/plugins/thegem-elements/" % PREFIX
    if VARIANT in ("", "other"):
        PAGES[base + "readme.txt"] = ("text/plain", "=== %s ===\nStable tag: %s\n" % (NAME, VERSION))
    else:
        assets = {
            "assets": [("css/thegem-elements.css", VERSION)],
            "libs": [("js/swiper/swiper.min.js", VERSION)],
            "core": [("css/thegem-portfolio.css", "5.9.3")],
            "mixed": [("css/thegem-a.css", "5.10.0"), ("css/thegem-b.css", "5.11.0")],
        }[VARIANT]
        home = "<html>%s</html>" % "".join('<link href="%s%s?ver=%s">' % (base, a, v) for a, v in assets)
        PAGES[PREFIX + "/"] = ("text/html", home)
else:
    css = "/*\n  Theme Name: %s\n  Author: Example\n  Version: %s\n*/\n" % (NAME, VERSION)
    PAGES["%s/wp-content/themes/%s/style.css" % (PREFIX, SLUG)] = ("text/css", css)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        page = PAGES.get(self.path)
        ctype, text = page if page else ("text/plain", "Not found")
        body = text.encode()
        self.send_response(200 if page else 404)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
