#!/usr/bin/env python3
"""WordPress mock for CVE-2024-45459 / 13796 / 13798 / 47297 / 47300 (LOT5081_APP)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5081_MODE_VARIANT", "patched") == "vuln"
APP = os.environ.get("LOT5081_APP", "slider")
MODE = os.environ.get("LOT5081_MODE", "")
DIR = os.environ.get("LOT5081_DIR", "")

# app: (slug, readme name, readme title, last affected, first fixed)
APPS = {
    "slider": ("woocommerce-products-slider", "readme.txt", " Product Slider for WooCommerce by PickPlugins", "1.13.50", "1.13.51"),
    "orders": ("post-grid", "readme.md", "Post Grid and Gutenberg Blocks - ComboBlocks", "2.3.5", "2.3.6"),
    "cppolls": ("cp-polls", "README.txt", "Polls CP", "1.0.74", "1.0.75"),
    "cubewp": ("cubewp-forms", "readme.txt", "CubeWP Forms - All-in-One Form Builder", "1.1.1", "1.1.2"),
    "users": ("post-grid", "readme.md", "Post Grid and Gutenberg Blocks - ComboBlocks", "2.3.6", "2.3.7"),
}
SLUG, README, TITLE, OLD, NEW = APPS[APP]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _no_route(self):
        self._send(404, '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}')

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            # The same page for every URL, repeating the version line without the readme title.
            return self._send(200, f"<html><body>Welcome\nStable tag: {OLD}\n</body></html>", "text/html")
        if path == f"{DIR}/wp-content/plugins/{SLUG}/{README}":
            title = "Some Other Plugin" if MODE == "other" else TITLE
            version = OLD if VULN else NEW
            if MODE == "trunk":
                # CP Polls releases up to 1.0.72: no version number in the header.
                last = "1.0.72" if VULN else NEW
                log = "== Changelog ==\n= 1.0.1 =\n* a\n= 1.0.9 =\n* b\n" + f"= {last} =\n* c\n"
                return self._send(200, f"=== {title} ===\nStable tag: trunk\n{log}", "text/plain")
            if MODE == "oldtitle":
                title = "Woocommerce Products Slider"
            return self._send(200, f"\ufeff=== {title} ===\nStable tag: {version}\n", "text/plain")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "catchall":
            return self._send(200, '{"noPosts":true}')
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if not route and MODE != "plain" and url.path.startswith(f"{DIR}/wp-json/"):
            route = url.path[len(f"{DIR}/wp-json"):]
        elif route and url.path != f"{DIR}/":
            route = ""
        if APP != "users" or MODE == "other" or route != "/post-grid/v2/get_users":
            return self._no_route()
        if VULN:
            return self._send(200, '{"noPosts":true}')
        return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
