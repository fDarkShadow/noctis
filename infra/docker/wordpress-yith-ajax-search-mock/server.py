#!/usr/bin/env python3
"""WordPress + YITH WooCommerce Ajax Search mock (CVE-2024-47350).

YITH_MODE: vuln (injectable search route), patched (category cast to int), noblock (2.8.0 with no page
exposing the nonce), backport (2.8.0 readme, route not injectable), other (another product).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("YITH_MODE", "patched")
ROOT = os.environ.get("YITH_ROOT", "")
NONCE = "0a1b2c3d4e"
VERSION = "2.8.1" if MODE == "patched" else "2.8.0"
PRODUCTS = [{"post_id": "10", "name": "Blue Hoodie"}, {"post_id": "11", "name": "Red Hoodie"}]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        params = parse_qs(url.query)
        if MODE == "other":
            return self._send(200, "<html><body>Another site</body></html>")
        if params.get("rest_route") == ["/ywcas/v1/search"] and url.path == ROOT + "/":
            return self._search(params)
        if url.path == ROOT + "/wp-content/plugins/yith-woocommerce-ajax-search/readme.txt":
            return self._send(200, f"=== YITH WooCommerce Ajax Search ===\nStable tag: {VERSION}\n", "text/plain")
        if url.path == ROOT + "/":
            if MODE == "noblock":
                return self._send(200, "<html><body>Shop</body></html>")
            settings = "%7B%22ajaxNonce%22%3A%22" + NONCE + "%22%7D"
            return self._send(200, "<html><head><script>var ywcasSettings = ywcasSettings || "
                              f"JSON.parse( decodeURIComponent( '{settings}' ) );</script>"
                              "<script src=\"/wp-content/plugins/yith-woocommerce-ajax-search/assets/js/blocks/"
                              "build/ywcas-settings.js\"></script></head></html>")
        self._send(404, "Not found")

    def _search(self, params):
        if params.get("security") != [NONCE]:
            return self._send(401, '{"code":"ywcas_not_allowed"}', "application/json")
        category = params.get("category", [""])[0]
        results = PRODUCTS
        if MODE == "vuln":
            m = re.search(r"' OR (\d+)=(\d+) AND ''!='$", category)
            results = PRODUCTS if m and m.group(1) == m.group(2) else []
        elif category.isdigit() and category != "0":
            results = []
        self._send(200, json.dumps({"fuzzyToken": "", "totalResults": len(results), "results": results}),
                   "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
