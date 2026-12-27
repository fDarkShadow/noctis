#!/usr/bin/env python3
"""Lot 5172 mocks. PRODUCT: linkz | rispacs | fpd. LOT5172_MODE: vuln | patched.
MOCK_MODE: other (not the product) | old (InstaRISPACS 3.0.0, no reflection) | readme / assets (FPD version only) | noplugin (FPD:
a reflecting product page without the plugin)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT5172_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "linkz")
MODE = os.environ.get("MOCK_MODE", "")


def linkz(path, qs):
    if path == "/wp-content/plugins/linkz-ai/readme.txt":
        v = "1.1.8" if VULN else "1.2.0"
        return 200, ("=== Linkz.ai - Automatic link previews on hover ===\nTags: embeds\n"
                     "Requires at least: 4.7\nStable tag: %s\n" % v)
    return 404, "Not found"


def rispacs(path, qs):
    if path != "/login":
        return 404, "Not found"
    version = "3.0.0" if MODE == "old" else "5.0.0"
    target = qs.get("loginTo", [""])[0]
    if not VULN or MODE == "old":
        target = html.escape(target)
    return 200, ('<html><head><title>Login : InstaRISPACS - Meddiff Technologies Pvt. Ltd.</title></head><body>'
                 '<form method="post" action="/login"><input type="hidden" name="loginTo" value="%s">'
                 '<input name="username"></form><footer>InstaRISPACS : %s</footer></body></html>' % (target, version))


def fpd(path, qs):
    base = "/wp-content/plugins/fancy-product-designer/"
    version = "6.1.7" if VULN else "6.1.8"
    asset = '<script src="%sassets/js/FancyProductDesigner-all.min.js?ver=%s"></script>' % (base, version)
    if MODE == "readme":
        if path == base + "readme.txt":
            return 200, "=== Fancy Product Designer ===\nStable tag: %s\n" % version
        return (200, "<html><body>shop</body></html>") if path == "/" else (404, "Not found")
    if MODE == "assets":
        return (200, "<html><head>%s</head><body>shop</body></html>" % asset) if path == "/" else (404, "Not found")
    if path == "/wp-json/wc/store/v1/products":
        return 200, '[{"id":7,"permalink":"http:\\/\\/shop.example\\/product\\/mug\\/"}]'
    if path == "/":
        return 200, "<html><body>shop</body></html>"
    if path == "/product/mug/":
        key = qs.get("cart_item_key", [""])[0]
        if not VULN:
            key = html.escape(key)
        if MODE == "noplugin":
            # reflects like the vulnerable page but loads nothing from the plugin
            asset = ""
        return 200, ('<html><head>%s</head><body><input type="hidden" name="fpd_remove_cart_item" value="%s">'
                     '</body></html>' % (asset, key))
    return 404, "Not found"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            # a site without the product that echoes the query back
            code, body = 200, "<html><body>%s</body></html>" % unquote(url.query)
        else:
            code, body = {"linkz": linkz, "rispacs": rispacs, "fpd": fpd}[PRODUCT](url.path, parse_qs(url.query))
        data = body.encode()
        self.send_response(code)
        ct = "text/plain" if url.path.endswith(".txt") else "text/html"
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
