#!/usr/bin/env python3
"""Static pages of commercial WordPress themes and of the iRecco Core plugin.

WPT_PRODUCT: vango | maxshop | tobel | overworld | irecco-core
WPT_MODE:    vuln (last affected version) | patched (first version above the affected range)
WPT_VARIANT: themes: "" | other (another theme) | homonym (same name, another vendor)
             plugin: "" (readme) | asset (no readme) | libs (only bundled libraries) | other (nothing)
                     stale (old readme, newer plugin asset)
WPT_PREFIX:  WordPress sub-directory, e.g. /wordpress
WPT_SLUG:    theme folder when it differs from the default one
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# product -> (folder, theme name, author, last affected version, first version above the range)
THEMES = {
    "vango": ("vango", "Vango", "goalthemes", "1.3.3", "1.3.4"),
    "maxshop": ("sw_maxshop", "SW Maxshop", "Magentech", "3.6.20", "3.6.21"),
    "tobel": ("tobel", "T\u00f6bel", "Elated Themes", "1.6", "1.6.1"),
    "overworld": ("overworld", "Overworld", "Edge Themes", "1.3", "1.3.1"),
}
PRODUCT = os.environ.get("WPT_PRODUCT", "vango")
VULN = os.environ.get("WPT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPT_VARIANT", "")
PREFIX = os.environ.get("WPT_PREFIX", "")


def pages():
    if PRODUCT in THEMES:
        folder, name, author, last, nxt = THEMES[PRODUCT]
        folder = os.environ.get("WPT_SLUG", folder)
        if VARIANT == "other":
            name = "Twenty Twenty-Four"
        if VARIANT == "homonym":
            author = "Example Studio"
        css = "/*\n  Theme Name: %s\n  Author: %s\n  Version: %s\n*/\n" % (name, author, last if VULN else nxt)
        return {"%s/wp-content/themes/%s/style.css" % (PREFIX, folder): ("text/css", css)}
    version = "1.3.6" if VULN else "1.3.7"
    base = PREFIX + "/wp-content/plugins/irecco-core"
    readme = "=== iRecco Core ===\nStable tag: %s\n" % version
    own = base + "/assets/js/irecco-core.js?ver=" + version
    lib = base + "/assets/js/swiper.min.js?ver=1.0.0"
    wp = PREFIX + "/wp-includes/js/jquery.js?ver=6.8.3"
    assets = {"asset": [own, lib, wp], "libs": [lib, wp], "stale": [base + "/assets/js/irecco-core.js?ver=1.3.7"]}.get(VARIANT, [wp])
    out = {PREFIX + "/": ("text/html", "<html>%s</html>" % "".join('<script src="%s"></script>' % a for a in assets))}
    if VARIANT in ("", "stale"):
        out[base + "/readme.txt"] = ("text/plain", readme)
    return out


PAGES = pages()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ct, body = PAGES.get(self.path, ("text/plain", "Not found"))
        data = body.encode()
        self.send_response(200 if self.path in PAGES else 404)
        self.send_header("Content-Type", ct + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
