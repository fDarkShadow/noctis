#!/usr/bin/env python3
"""WordPress mock for Yahoo! WebPlayer, XmasB Quotes, Theme Switcher Reloaded, NextGEN Gallery Search and
tagDiv Opt-In Builder (MOCK_PRODUCT). MOCK_VARIANT: other (another product under the same path), oldname
(Yahoo! plugin 1.x readme), noasset
(Newspaper theme whose home page does not load the Opt-In Builder)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "ymp")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# slug, readme title, vulnerable version, later version
PLUGINS = {
    "ymp": ("yahoo-media-player", "Yahoo! WebPlayer", "2.0.6", "2.0.7"),
    "xmasb": ("xmasb-quotes", "XmasB Quotes", "1.6.1", "1.6.2"),
    "tsr": ("theme-switcher-reloaded", "Theme Switcher Reloaded", "1.1", "1.2"),
    "ngg": ("nextgen-gallery-search-galleries", "NextGEN Gallery Search", "2.12", "2.13"),
}
OTHER = VARIANT == "other"


def files():
    if PRODUCT == "tdoib":
        name = "Newspaper Child" if OTHER else "Newspaper"
        style = "/*\nTheme Name: %s\nAuthor: tagDiv\nVersion: %s\n*/\n" % (name, "12.7.3" if VULN else "12.7.4")
        return {"/wp-content/themes/Newspaper/style.css": (style, "text/css")}
    slug, title, old, new = PLUGINS[PRODUCT]
    version = old if VULN else new
    if OTHER:
        title = "Another Plugin"
    if VARIANT == "oldname":
        title, version = "Yahoo! Media Player", "1.3"
    readme = "=== %s ===\r\nStable tag: %s\r\n\r\n== Changelog ==\r\n\r\n= %s =\r\n* Update\r\n" % (title, version, version)
    return {"/wp-content/plugins/%s/readme.txt" % slug: (readme, "text/plain")}


def home():
    head = '<meta name="generator" content="WordPress 6.8.1" />'
    if PRODUCT == "tdoib" and VARIANT != "noasset":
        head += '<script src="%s/wp-content/plugins/td-subscription/assets/js/tds.js?ver=6.8.1"></script>' % PREFIX
    return "<html><head>%s</head><body><p>Home</p></body></html>" % head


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
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):] or "/"
        found = files().get(path)
        if found:
            return self._send(200, *found)
        if path == "/":
            return self._send(200, home())
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
