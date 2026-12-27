#!/usr/bin/env python3
"""WCFM Marketplace store list (CVE-2024-44009). WCFM_MODE=vuln writes wcfmmp_radius_lat unescaped (3.6.11),
anything else escapes it (3.6.12). WCFM_RADIUS=off omits the radius fields, as with radius search disabled.
PHP magic quotes are reproduced."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WCFM_MODE", "patched") == "vuln"
RADIUS = os.environ.get("WCFM_RADIUS", "on") != "off"
VERSION = "3.6.11" if VULN else "3.6.12"
PAGE = os.environ.get("WCFM_PAGE", "/boutiques/")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if q.get("rest_route") == ["/wp/v2/pages"]:
            link = "http:\\/\\/shop.example" + PAGE.replace("/", "\\/")
            return self._send(200, '[{"link":"%s"}]' % link, "application/json")
        if u.path == "/wp-content/plugins/wc-multivendor-marketplace/readme.txt":
            return self._send(200, "=== WCFM Marketplace - Multivendor Marketplace for WooCommerce ===\nStable tag: %s\n" % VERSION, "text/plain")
        page = urlsplit(PAGE)
        if u.path == page.path and all(q.get(k) == v for k, v in parse_qs(page.query).items()):
            lat = q.get("wcfmmp_radius_lat", [""])[0].replace('"', '\\"')
            if not VULN:
                lat = html.escape(lat)
            field = '<input type="hidden" id="wcfmmp_radius_lat" name="wcfmmp_radius_lat" value="%s">' % lat if RADIUS else ""
            return self._send(200, '<link href="/wp-content/plugins/wc-multivendor-marketplace/assets/css/s.css"><form class="wcfmmp-store-search-form">%s</form>' % field)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
