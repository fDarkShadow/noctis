#!/usr/bin/env python3
"""Lot 6513 mock. MOCK_APP: pos | showcase | mapsvg | rad | antibots | other. LOT6513_MODE: vuln | patched.
MOCK_PROBE=off keeps the readme of the mode but refuses the probe (version fallback)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT6513_MODE", "patched") == "vuln"
APP = os.environ.get("MOCK_APP", "other")
PROBE = VULN and os.environ.get("MOCK_PROBE", "on") == "on"

# app -> (slug, readme name, title, vulnerable release, fixed release)
PLUGINS = {
    "pos": ("woocommerce-pos", "readme.txt", "WooCommerce POS - Point of Sale", "1.7.8", "1.7.9"),
    "showcase": ("rs-wp-books-showcase", "readme.txt", "RS WP Book Showcase", "6.7.70", "6.7.71"),
    "mapsvg": ("mapsvg-lite-interactive-vector-maps", "README.txt", "MapSVG - Vector maps, Image maps", "8.6.9", "8.6.10"),
    "rad": ("residential-address-detection", "readme.txt", "Residential Address Detection", "2.5.9", "2.5.10"),
    "antibots": ("antibots", "readme.txt", "Stop and Block bots plugin Anti bots ", "1.48", "1.49"),
}
CAPTION = re.compile(r'\[caption width=1 caption=(\w+)\]x\[/caption\]')


def figure(mark):
    return ('<figure style="width: 1px" class="wp-caption alignnone">x<figcaption class="wp-caption-text">'
            + mark + '</figcaption></figure>')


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

    def _json(self, code, obj):
        self._send(code, json.dumps(obj).replace("/", "\\/"), "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if APP not in PLUGINS:
            # Unrelated site: echoes the request and answers admin-ajax with an empty page.
            if url.path == "/wp-admin/admin-ajax.php":
                return self._send(200, "")
            return self._send(200, "<html><p>No results for " + self.path + "</p></html>")
        slug, readme, title, old, new = PLUGINS[APP]
        if url.path == f"/wp-content/plugins/{slug}/{readme}":
            ver = old if VULN else new
            return self._send(200, f"=== {title} ===\nStable tag: {ver}\n\n== Changelog ==\n= {ver} =\n* Fix \U0001f389\n", "text/plain")
        if APP == "pos" and route == "/wcpos/v1/settings/general" and query.get("wcpos") == ["1"]:
            if PROBE:
                return self._json(200, {"pos_only_products": False, "force_ssl": True, "barcode_field": "_sku"})
            return self._json(401, {"code": "rest_forbidden", "data": {"status": 401}})
        if APP == "showcase" and route == "/rswpbs/v1/render-shortcode":
            hit = CAPTION.search(" ".join(v for values in query.values() for v in values))
            if PROBE and hit:
                return self._json(200, '<div class="rswpbs-books"></div>' + figure(hit.group(1)) + '" books_per_page="8"]')
            if VULN:
                return self._json(401, {"code": "rest_forbidden", "data": {"status": 401}})
            return self._json(200, '<div class="wp-block-rswpbs-book-block"></div>')
        if APP == "mapsvg" and route.startswith("/mapsvg/v1/shortcodes/"):
            hit = CAPTION.search(route.replace('width="1"', "width=1"))
            if PROBE and hit:
                return self._send(200, figure(hit.group(1)))
            return self._json(404, {"code": "rest_no_route", "data": {"status": 404}})
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        action = form.get("action", [""])[0]
        if urlsplit(self.path).path == "/wp-admin/admin-ajax.php":
            if APP == "other":
                return self._send(200, "")
            if APP == "rad" and action == "en_need_suspended_rad_ajax":
                return self._send(200, "[]0") if PROBE else self._send(400, "0")
            if APP == "antibots" and action == "antibots_add_whitelist":
                return self._send(200, "") if PROBE else self._send(200, "Security Error: Invalid or missing nonce.")
            return self._send(400, "0")
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
