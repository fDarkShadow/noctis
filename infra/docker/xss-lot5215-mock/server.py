#!/usr/bin/env python3
"""WordPress mock for Next-Cart, Financial Stocks, My auctions allegro and kvCORE IDX (lot 5215).

MOCK_PRODUCT: nextcart, stocks, auctions, kvcore.
MOCK_MODE: vuln, patched (fixed or newer release), other (another product's files). MOCK_DIR: install sub-directory.
MOCK_KIND: asset (stocks: version on the home page only); for kvcore: noshortcode (no page runs a plugin
shortcode), plain (the shortcode page is not the first one probed), reflect (newer version number but the raw canonical link), echo (the value comes back outside it).
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "nextcart")
MODE = os.environ.get("MOCK_MODE", "patched")
KIND = os.environ.get("MOCK_KIND", "")
DIR = os.environ.get("MOCK_DIR", "")
VULN = MODE == "vuln"
PLUGINS = DIR + "/wp-content/plugins/"
OTHER = "Some Other Plugin"


def readme(title, stable, changelog=""):
    return "=== %s ===\nContributors: noctis\nStable tag: %s\n\n== Changelog ==\n\n%s" % (title, stable, changelog)


def routes():
    if PRODUCT == "nextcart":
        title = OTHER if MODE == "other" else "Next-Cart Store to WooCommerce Migration"
        top = "3.9.2" if MODE != "patched" else "3.9.4"
        log = "= 3.9.0 =\n* Change\n\n= %s =\n* Change\n" % top
        return {PLUGINS + "nextcart-woocommerce-migration/readme.txt": (readme(title, "trunk", log), "text/plain")}
    if PRODUCT == "auctions":
        title = OTHER if MODE == "other" else "My auctions allegro"
        version = "3.6.18" if MODE == "patched" else "3.6.17"
        return {PLUGINS + "my-auctions-allegro-free-edition/readme.txt": (readme(title, version), "text/plain")}
    if PRODUCT == "stocks":
        # no fixed release exists: "patched" stands for any later version number
        version = "1.11.0" if MODE == "patched" else "1.10.3"
        slug = "another-plugin" if MODE == "other" else "live-stock-prices-for-wordpress"
        if KIND == "asset":
            tag = '<script src="%s%s/js/eod-stock-prices.js?ver=1.10.2"></script>' % (PLUGINS, slug)
            return {DIR + "/": (tag, "text/html")}
        title = OTHER if MODE == "other" else "Financial Stocks & Crypto Market Data Plugin"
        return {PLUGINS + "live-stock-prices-for-wordpress/readme.txt": (readme(title, version), "text/plain")}
    return {}


ROUTES = routes()
KV_VERSION = "2.3.36" if MODE == "patched" else "2.3.35"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def kvcore(self):
        url = urlsplit(self.path)
        pairs = parse_qsl(url.query)
        slug = "another-plugin" if MODE == "other" else "kvcore-idx"
        host = "%s://%s" % ("https" if hasattr(self.connection, "cipher") else "http", self.headers.get("Host"))
        page = "/homes/" if KIND == "plain" else "/listings-sitemap/"
        head = "<link href='%s%s/public/css/kvcoreidx.css?ver=%s' rel='stylesheet'>" % (PLUGINS, slug, KV_VERSION)
        if url.path == PLUGINS + "kvcore-idx/README.txt" and MODE != "other":
            self._send(200, readme("kvCORE IDX", "trunk", "= 1.5.0.0 =\n* Initial release\n"))
        elif url.path == DIR + "/wp-json/wp/v2/pages":
            links = [{"link": host + DIR + p} for p in ("/about/", page)]
            self._send(200, json.dumps(links, separators=(",", ":")).replace("/", "\\/"), "application/json")
        elif url.path in (DIR + "/", DIR + "/about/", DIR + page):
            body = "<p>page</p>"
            if url.path == DIR + page and pairs and KIND != "noshortcode":
                raw = MODE != "patched" or KIND == "reflect"
                # WordPress adds slashes to request values before the plugin reads them
                esc = (lambda v: v.replace('"', '\\"')) if raw else html.escape
                query = "&".join("%s=%s" % (esc(k), esc(v)) for k, v in pairs)
                if KIND == "echo":
                    body = "<p>you asked for %s</p>" % "&".join("%s=%s" % p for p in pairs)
                else:
                    head += "<link rel='canonical' href=\"%s%s/?%s\" />" % (host, url.path.rstrip("/"), query)
            self._send(200, "<html><head>%s</head><body>%s</body></html>" % (head, body), "text/html")
        else:
            self._send(404, "Not found")

    def do_GET(self):
        if PRODUCT == "kvcore":
            self.kvcore()
            return
        path = self.path.split("?")[0]
        if path in ROUTES:
            self._send(200, *ROUTES[path])
        elif path == DIR + "/":
            self._send(200, "<html><body>Welcome</body></html>", "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
