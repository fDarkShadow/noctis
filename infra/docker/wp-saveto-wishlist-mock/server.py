#!/usr/bin/env python3
"""SaveTo Wishlist Lite mock (CVE-2026-89236): readme.txt and the public wishlist items route."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SAVETO_MODE", "patched") == "vuln"
# "empty": no public wishlist exists (only the version can be read). "other": another plugin answers. "backport": old readme, fixed route.
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("SAVETO_PREFIX", "")
PUBLIC_ID = "3"
COLUMNS = {"id", "sort_order", "product_id", "variation_id", "quantity", "priority", "name", "created_at", "updated_at"}
README = PREFIX + "/wp-content/plugins/saveto-wishlist-lite-for-woocommerce/readme.txt"
ROUTE = "/saveto-wishlist/v1/frontend/endpoints/wishlist-items"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == README:
            title = "Another Wishlist" if VARIANT == "other" else "SaveTo Wishlist Lite – WooCommerce Wishlist"
            version = "1.1.4" if VULN else "1.1.5"
            self._send(200, f"=== {title} ===\nContributors: jkohlbach\nStable tag: {version}\n", "text/plain; charset=utf-8")
        elif url.path == PREFIX + "/" and query.get("rest_route") == [ROUTE] and VARIANT != "other":
            self._items(query)
        else:
            self._send(404, '{"code":"rest_no_route"}')

    def _items(self, query):
        wanted = query.get("collection_id", [""])[0]
        if VARIANT == "empty" or wanted != PUBLIC_ID:
            self._send(401, '{"code":"rest_forbidden_context","data":{"status":401}}')
            return
        column = query.get("sort_column", ["sort_order"])[0]
        items = [{"id": "7", "collection_id": PUBLIC_ID, "product_id": "11", "quantity": "1"}]
        # The affected release interpolates the column: an unknown one makes the item query fail, the count still runs.
        if VULN and VARIANT != "backport" and not re.fullmatch("|".join(COLUMNS), column):
            items = []
        self._send(200, json.dumps({"data": items, "total": 1, "currentPage": 1}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
