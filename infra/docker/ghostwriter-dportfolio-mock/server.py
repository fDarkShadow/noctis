#!/usr/bin/env python3
"""WordPress site with one theme or plugin of CVE-2025-23988, -23994, -23995, -23998 or -24534.

PRODUCT     ghostwriter | tantyyellow | the-ultralight | estatebud-properties-listings | dportfolio | other
WPXSS_MODE  vuln: affected release, search term printed raw; patched: next release number, term escaped
PREFIX      optional WordPress subdirectory
VIEW        inactive: theme installed but another one is active
            assets: plugin without readme, its own assets on the home page
            libraries: plugin without readme, only bundled library assets on the home page
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPXSS_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
PREFIX = os.environ.get("PREFIX", "")
VIEW = os.environ.get("VIEW", "")

# slug: (Theme Name, affected version, later version)
THEMES = {
    "ghostwriter": ("Ghostwriter", "1.4", "1.5"),
    "tantyyellow": ("TantyYellow", "1.0.0.5", "1.0.0.6"),
    "the-ultralight": ("The Ultralight", "1.0.9", "1.3"),
}
# slug: (readme file, readme title, affected version, later version, own asset, library asset)
PLUGINS = {
    "estatebud-properties-listings": ("README.txt", "Estatebud - Properties & Listings", "5.5.0", "5.5.1",
                                      "public/css/estatebud-public.css", "public/js/slick.min.js"),
    "dportfolio": ("readme.txt", "DPortfolio", "2.0", "2.1",
                   "assets/css/frontend.css", "assets/js/imagesloaded.pkgd.min.js"),
}
SEARCH = {
    "ghostwriter": '<h2 class="search-title">Search Results: {}</h2>',
    "tantyyellow": '<a aria-label="Current page" tabindex="0">\n\n\tSearch Results for &quot;{}&quot;\t</a>',
}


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
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if PRODUCT in THEMES:
            return self.theme(path, parse_qs(url.query).get("s", [""])[0])
        if PRODUCT in PLUGINS:
            return self.plugin(path)
        if path == "/":
            return self._send(200, '<html><head><link href="/wp-content/themes/twentytwelve/style.css"></head></html>')
        self._send(404, "Not found")

    def theme(self, path, term):
        name, old, new = THEMES[PRODUCT]
        if path == f"/wp-content/themes/{PRODUCT}/style.css":
            return self._send(200, f"/*\nTheme Name: {name}\nVersion: {old if VULN else new}\n*/\n", "text/css")
        if path != "/":
            return self._send(404, "Not found")
        active = "twentytwelve" if VIEW == "inactive" else PRODUCT
        body = ""
        if term and active in SEARCH:
            body = SEARCH[active].format(term if VULN else html.escape(term))
        self._send(200, f'<html><head><link href="/wp-content/themes/{active}/style.css"></head>'
                        f"<body>{body}</body></html>")

    def plugin(self, path):
        readme, title, old, new, own, library = PLUGINS[PRODUCT]
        version = old if VULN else new
        root = f"/wp-content/plugins/{PRODUCT}/"
        if path == root + readme and not VIEW:
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if path != "/":
            return self._send(404, "Not found")
        asset = ""
        if VIEW == "assets":
            asset = f"{root}{own}?ver={old if PRODUCT == 'dportfolio' else version}"
        elif VIEW == "libraries":
            asset = f"{root}{library}?ver=1.0"
        self._send(200, f"<html><head><link href='{PREFIX}{asset}' rel='stylesheet'></head></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
