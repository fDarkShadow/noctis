#!/usr/bin/env python3
"""WordPress plugin mock for lot 5397 (CVE-2024-43237, 43253, 43258, 43264).

PRODUCT   plugin slug served ("other" = another plugin's readme)
LOT_MODE  vuln | patched
PREFIX    optional directory WordPress lives under
NO_PROOF  "1": the REST routes answer 404 (release reported from its version)
CATCH_ALL "1": every other path answers 200 with a page
          "rest": every route of the plugin namespace answers like the targeted one
OPEN_API  "1": fixed Tag Groups release whose administrator opened the public API
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
PREFIX = os.environ.get("PREFIX", "")
NO_PROOF = os.environ.get("NO_PROOF") == "1"
CATCH_ALL = os.environ.get("CATCH_ALL", "")
OPEN_API = os.environ.get("OPEN_API") == "1"
JSON = "application/json; charset=UTF-8"

# Store Locator Plus has no fixed release: its "fixed" side stands for a later one that protects the route.
# slug: (readme file, readme title, affected release, fixed release, route)
PLUGINS = {
    "tag-groups": ("readme.txt", "=== Tag Groups is the Advanced Way to Display Your Taxonomy Terms===",
                   "2.0.3", "2.0.4", "/tag-groups/v1/groups"),
    "clover-online-orders": ("readme.txt", "\ufeff=== Smart Online Order for Clover ===",
                             "1.5.6", "1.5.7", "/moo-clover/v1/clean/items/1/1"),
    "store-locator-le": ("readme.txt", "=== Store Locator Plus\u00ae ===",
                         "2503.05.02", "2601.01.01", "/store-locator-plus/v2/options/all"),
    "mediavine-create": ("README.txt", "=== Create by Mediavine ===", "1.9.8", "1.9.9", "/mv-create/v1/reviews"),
}


def readme(slug):
    _, title, affected, fixed, _ = PLUGINS[slug]
    version = affected if VULN else fixed
    stable = "trunk" if slug == "mediavine-create" else version
    return f"{title}\nStable tag: {stable}\n\nSample readme.\n\n== Changelog ==\n\n= {version} =\n* Maintenance release.\n"


def forbidden():
    return 401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", allow=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if allow:
            self.send_header("Allow", allow)
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if PRODUCT not in PLUGINS:
            if path.lower().endswith("/readme.txt"):
                return self._send(200, "=== Some Other Plugin ===\nStable tag: 1.0.0\n")
            return self._send(404, "Not found")
        name, _, _, _, target = PLUGINS[PRODUCT]
        if path == f"/wp-content/plugins/{PRODUCT}/{name}":
            return self._send(200, readme(PRODUCT))
        if CATCH_ALL == "1":
            return self._send(200, "<html><body>OK</body></html>", "text/html", "GET, POST")
        if path.startswith("/wp-json/"):
            route = path[len("/wp-json"):]
        elif path == "/index.php":
            route = parse_qs(url.query).get("rest_route", [""])[0]
        else:
            return self._send(404, "Not found")
        same = CATCH_ALL == "rest" and route.rsplit("/", 1)[0] == target.rsplit("/", 1)[0]
        if NO_PROOF or (route != target and not same):
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', JSON)
        return getattr(self, "_" + PRODUCT.replace("-", "_"))()

    def _tag_groups(self):
        if self.command != "GET":
            return self._send(404, "Not found")
        if VULN or OPEN_API:
            return self._send(200, '[{"term_group":0,"label":"not assigned","position":0,"terms":[],'
                                   '"is_parent":false}]', JSON, "GET")
        return self._send(*forbidden(), JSON)

    def _clover_online_orders(self):
        # OPTIONS only: the route itself would remove inventory rows.
        if self.command != "OPTIONS":
            return self._send(500, "the cleanup route must not be called")
        body = '{"namespace":"moo-clover\\/v1","methods":["GET"],"endpoints":[{"methods":["GET"],"args":[]}]}'
        return self._send(200, body, JSON, "GET" if VULN else None)

    def _store_locator_le(self):
        if self.command == "GET" and VULN:
            options = {"store-locator-le": {"settings": {"options": {"broadcast_timestamp": "0",
                                                                     "google_server_key": ""}}}}
            return self._send(201, json.dumps(options, separators=(",", ":")), JSON, "GET")
        return self._send(*forbidden(), JSON)

    def _mediavine_create(self):
        if self.command != "GET":
            return self._send(404, "Not found")
        if VULN:
            review = {"id": 1, "creation": "1", "author_email": "reader@example.invalid", "author_name": "Reader"}
            return self._send(200, json.dumps([review], separators=(",", ":")), JSON, "POST, GET")
        return self._send(*forbidden(), JSON)

    do_GET = do_OPTIONS = do_POST = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
