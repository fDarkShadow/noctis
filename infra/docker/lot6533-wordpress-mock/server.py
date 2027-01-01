#!/usr/bin/env python3
"""WordPress mock for lot 6533: 3D FlipBook (CVE-2025-58226), TI WooCommerce Wishlist (CVE-2025-58247),
WP Project Manager (CVE-2025-58269) and the imEvent theme (CVE-2025-58243).

LOT6533_MODE: vuln, patched, other (unrelated plugins and theme at the same paths), nodraft (vulnerable 3D FlipBook
with only published books), blocked (wishlist API refused by a firewall), inactive (plugin files present, routes absent).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT6533_MODE", "patched")
OLD = MODE in ("vuln", "nodraft", "blocked", "inactive")

PLUGINS = {
    "interactive-3d-flipbook-powered-physics-engine": ("3D FlipBook \u2013 PDF Embedder, PDF Flipbook Viewer", "1.16.16", "1.16.17"),
    "ti-woocommerce-wishlist": ("TI WooCommerce Wishlist", "2.10.0", "2.11.0"),
    "wedevs-project-manager": ("Project Management, Kanban Board \u2013 WP Project Manager", "2.6.25", "2.6.26"),
}


def book(ident, title, name):
    return {"ID": ident, "title": title, "type": "pdf", "autoThumbnail": None, "post_name": name, "post_type": "3d-flip-book"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, value):
        # Same layout as wp_send_json / the REST server: no spaces.
        self._send(code, json.dumps(value, separators=(",", ":")), "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        path = url.path
        if path.startswith("/wp-content/plugins/") and path.endswith("/readme.txt"):
            entry = PLUGINS.get(path.split("/")[3])
            if entry is None:
                return self._send(404, "Not found")
            title, old, new = entry
            if MODE == "other":
                title = "Another Plugin"
            version = old if OLD else new
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n")
        if path == "/wp-content/themes/imevent/style.css":
            name = "Twenty Twenty" if MODE == "other" else "imEvent"
            version = "3.4.0" if OLD else "3.4.1"
            return self._send(200, f"/*\nTheme Name: {name}\nAuthor: Jthemes\nVersion: {version}\n*/\n", "text/css")
        if path == "/wp-admin/admin-ajax.php" and query.get("action") == ["fb3d_send_posts"]:
            if MODE in ("other", "inactive"):
                return self._send(400, "0")
            books = [book(4, "Catalogue", "catalogue")]
            if MODE in ("vuln", "blocked"):
                books.append(book(5, "Next catalogue", ""))
            return self._json(200, {"code": 0, "posts": books})
        route = query.get("rest_route", [""])[0]
        if route.startswith("/wc/v3/wishlist/get_by_user/"):
            if MODE in ("other", "inactive"):
                return self._json(404, {"code": "rest_no_route", "message": "No route was found matching the URL and request method.", "data": {"status": 404}})
            if MODE == "blocked":
                return self._send(403, "Request blocked")
            if OLD:
                return self._json(400, {"code": "ti_woocommerce_wishlist_api_wishlist_not_found", "message": "No wishlists found for this user.", "data": {"status": 400}})
            return self._json(401, {"code": "ti_woocommerce_wishlist_rest_unauthorized", "message": "Authentication is required.", "data": {"status": 401}})
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
