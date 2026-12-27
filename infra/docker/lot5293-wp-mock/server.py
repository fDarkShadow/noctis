#!/usr/bin/env python3
"""WordPress plugin mock for CVE-2024-9212, 9213, 9217, 9218 and 9219.

MOCK_PRODUCT: sku, sms, cur, mag or sb. MOCK_MODE: vuln, patched, noproof (vulnerable version, no page shows the
sink), other (another plugin's readme) or catchall (any path echoes the request, no readme). MOCK_PREFIX: sub
directory of WordPress.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "sku")
MODE = os.environ.get("MOCK_MODE", os.environ.get("LOT5293_MODE", "patched"))
PREFIX = os.environ.get("MOCK_PREFIX", "")

# key: slug, readme title, last vulnerable release, fixed release
PRODUCTS = {
    "sku": ("sku-for-woocommerce", "SKU Generator for WooCommerce", "1.6.2", "1.6.3"),
    "sms": ("persian-woocommerce-sms", "\u0627\u0641\u0632\u0648\u0646\u0647 Persian WooCommerce SMS", "7.0.2", "7.0.3"),
    "cur": ("currency-switcher-woocommerce", "Currency Switcher for WooCommerce", "2.16.2", "2.16.3"),
    "mag": ("magazine-blocks", "Magazine Blocks \u2013 Blog Designer, Magazine & Newspaper Website Builder", "1.3.14", "1.3.15"),
    "sb": ("share-button", "WordPress Social Share Buttons", "1.19", "1.20"),
}
SLUG, TITLE, OLD, NEW = PRODUCTS[PRODUCT]
VERSION = NEW if MODE == "patched" else OLD


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _link(self, path, query, extra):
        """What add_query_arg() prints: values are re-encoded, parameter names are not."""
        pairs = parse_qsl(query, keep_blank_values=True) + [extra]
        link = path + "?" + "&".join(f"{k}={v}" for k, v in pairs)
        if MODE == "patched":
            link = html.escape(link.replace("<", "").replace(">", "").replace('"', ""))
        return link

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            link = self._link(url.path, url.query, ("alg_currency", "USD"))
            self._send(200, f'<a id="alg_currency_USD" href="{link}">USD</a><a class="page-link" href="{link}">1</a>')
            return
        if not url.path.startswith(PREFIX + "/"):
            self._send(404, "Not found")
            return
        path = url.path[len(PREFIX):]
        slug, title = SLUG, TITLE
        if MODE == "other":
            slug, title = SLUG, "Another Plugin"
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            self._send(200, f"=== {title} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} - 2024-09-26 =\n* Fix.\n", "text/plain")
        elif "rest_route=/wp/v2/pages" in url.query:
            found = PRODUCT in ("cur", "mag") and MODE != "noproof"
            body = '[{"link":"http:\\/\\/site.example' + PREFIX.replace("/", "\\/") + '\\/demo\\/"}]' if found else "[]"
            self._send(200, body, "application/json")
        elif path == "/demo/" and PRODUCT == "cur" and MODE != "noproof":
            link = self._link(url.path, url.query, ("alg_currency", "USD"))
            self._send(200, f'<div id="alg_currency_selector"><a id="alg_currency_USD" href="{link}">US dollar</a></div>')
        elif path == "/demo/" and PRODUCT == "mag" and MODE != "noproof":
            link = self._link(url.path, url.query, ("block_id_abc12345", "1"))
            self._send(200, f'<ul class="mzb-pagination-numbers"><li class="page-item current"><a class="page-link" href="{link}">1</a></li></ul>')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
