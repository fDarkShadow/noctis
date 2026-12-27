#!/usr/bin/env python3
"""WordPress sites with one plugin each (WP EasyCart, SureForms, Sunshine Photo Cart, Directorist,
Super Socializer), vulnerable or fixed release."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5340_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT5340_PRODUCT", "easycart")
# other: another plugin; noprobe: affected release whose request proof fails; catchall: answers
# every request alike; noreadme: the readme is not served.
VARIANT = os.environ.get("LOT5340_VARIANT", "")
PREFIX = os.environ.get("LOT5340_PREFIX", "")

# slug, readme title, last affected release, fixed release
PRODUCTS = {
    "easycart": ("wp-easycart", "Shopping Cart & eCommerce Store", "5.7.8", "5.7.9"),
    "sureforms": ("sureforms", "SureForms - Drag and Drop Form Builder for WordPress", "1.2.2", "1.2.3"),
    "sunshine": ("sunshine-photo-cart", "Sunshine Photo Cart: Free Client Galleries for Photographers", "3.0.24", "3.1"),
    "directorist": ("directorist", "Directorist - WordPress Business Directory Plugin", "7.8.4", "7.8.5"),
    "socializer": ("super-socializer", "Social Share, Social Login and Social Comments Plugin - Super Socializer", "7.14", "7.14.1"),
}
SLUG, TITLE, LAST, FIXED = PRODUCTS[PRODUCT]
VERSION = LAST if VULN else FIXED

INVOICE = ('<html><head><title>Invoice for Order #0</title></head><body><div id="sunshine--invoice">'
           '<table id="sunshine--invoice--pageheader"></table>'
           '<table id="sunshine--invoice--order-totals"></table></div></body></html>')
WIZARD = ('<html><head><title>Directorist &rsaquo; Setup Wizard</title></head>'
          '<body class="atbdp-setup wp-core-ui"><ul class="atbdp-setup-steps atbdp-none"></ul></body></html>')
ERROR = ('<html><head><title>WordPress &rsaquo; Error</title></head><body id="error-page">'
         '<div class="wp-die-message"><p>There has been a critical error on this website.</p></div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if VARIANT == "catchall":
            if PRODUCT == "socializer":
                return self._send(500, ERROR)
            return self._send(200, INVOICE if PRODUCT == "sunshine" else WIZARD)
        if path == f"/wp-content/plugins/{SLUG}/readme.txt":
            if VARIANT == "noreadme":
                return self._send(403, "Forbidden")
            return self._readme()
        if path == "/":
            key = query.get("SuperSocializerKey", [""])[0]
            if PRODUCT == "socializer" and VULN and VARIANT not in ("noprobe", "other") and "&search[]=" in key:
                return self._send(500, ERROR)
            asset = ""
            if VARIANT != "other":
                asset = f'<link rel="stylesheet" href="/wp-content/plugins/{SLUG}/css/front.css?ver={VERSION}">'
            return self._send(200, f"<html><head>{asset}</head><body>blog</body></html>")
        if path == "/wp-admin/admin-ajax.php" and "action" in query:
            probing = VULN and VARIANT not in ("noprobe", "other")
            if probing and PRODUCT == "sunshine" and "sunshine_invoice" in query and query.get("post") == ["0"]:
                return self._send(200, INVOICE)
            if probing and PRODUCT == "directorist" and query.get("page") == ["directorist-setup"]:
                return self._send(200, WIZARD)
            return self._send(400, "0")
        return self._send(404, "Not found")

    def _readme(self):
        title = "Unrelated Plugin" if VARIANT == "other" else TITLE
        return self._send(200, f"=== {title} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Changes\n",
                          "text/plain; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
