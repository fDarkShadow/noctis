#!/usr/bin/env python3
"""WordPress mock for the lot 6556 tests (CVE-2025-64294, 64296, 64370, 64384, 64632).

MOCK_PRODUCT: snow, fb, yop, sm or jfb. MOCK_MODE: vuln, patched or other (another product under the same path).
snow also has assets / assets_fixed (no readme, plugin assets on the home page) and libs (only the bundled library).
jfb also has gateways (payment routes registered), blocked (anonymous REST refused, old readme), inactive (readme
served, plugin deactivated) and broken (every POST answers 500).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "jfb")
MODE = os.environ.get("MOCK_MODE", "patched")
FIXED = MODE == "patched"

PLUGINS = {
    # slug, readme file, title, vulnerable version, fixed version
    "snow": ("wp-snow-effect", "README.txt", "WP Snow Effect", "1.1.19", "1.1.20"),
    "fb": ("facebook-for-woocommerce", "readme.txt", "Facebook for WooCommerce", "3.5.7", "3.5.8"),
    "yop": ("yop-poll", "readme.txt", "YOP Poll", "6.5.38", "6.5.39"),
    "sm": ("google-sitemap-generator", "readme.txt", "XML Sitemap Generator for Google", "4.1.22", "4.1.23"),
    "jfb": ("jetformbuilder", "readme.txt", "JetFormBuilder — Dynamic Blocks Form Builder", "3.5.3", "3.5.4"),
}
SLUG, README, TITLE, OLD, NEW = PLUGINS[PRODUCT]
VERSION = NEW if FIXED else OLD

CRITICAL = ('<!DOCTYPE html><html><head><title>WordPress &rsaquo; Error</title></head><body id="error-page">'
            '<div class="wp-die-message"><p>There has been a critical error on this website.</p></div></body></html>')
FORBIDDEN = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'
NO_ROUTE = ('{"code":"rest_no_route","message":"No route was found matching the URL and request method.",'
            '"data":{"status":404}}')
INDEX = ('{"namespace":"jet-form-builder\\/v1","routes":{"\\/jet-form-builder\\/v1":{"methods":["GET"]},'
         '"\\/jet-form-builder\\/v1\\/ai\\/generate":{"methods":["POST"]}}}')


def readme():
    title = "Another Plugin" if MODE == "other" else TITLE
    stable = VERSION
    if PRODUCT == "fb":
        # the released readme keeps the previous number in its Stable tag
        stable = "3.5.7" if FIXED else "3.5.6"
    return f"=== {title} ===\nStable tag: {stable}\n\n== Changelog ==\n\n= {VERSION} - 2025-09-01 =\n* Release.\n"


def home():
    base = f"/wp-content/plugins/{SLUG}"
    links = [f'<script src="{base}/public/js/jsnow.js?ver=1.5"></script>']
    if MODE in ("assets", "assets_fixed"):
        version = "1.1.19" if MODE == "assets" else "1.1.20"
        links.append(f'<link href="{base}/public/css/wp-snow-effect-public.css?ver={version}">')
    return f"<!DOCTYPE html><html><head>{''.join(links)}</head><body></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _rest(self, route):
        if PRODUCT != "jfb" or MODE in ("other", "inactive"):
            return self._send(404, NO_ROUTE, "application/json")
        if MODE == "blocked":
            return self._send(401, FORBIDDEN, "application/json")
        if route == "/jet-form-builder/v1" and self.command == "GET":
            return self._send(200, INDEX, "application/json")
        if route == "/jet-form-builder/v1/payments/count" and self.command == "GET":
            if MODE == "gateways":
                return self._send(200, '{"total":0}', "application/json")
            if FIXED:
                return self._send(404, NO_ROUTE, "application/json")
        if route == "/jet-form-builder/v1/ai/generate" and self.command == "POST":
            if FIXED:
                return self._send(401, FORBIDDEN, "application/json")
            return self._send(500, CRITICAL, "text/html; charset=utf-8")
        return self._send(404, NO_ROUTE, "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if MODE == "broken" and self.command == "POST":
            return self._send(500, CRITICAL, "text/html; charset=utf-8")
        if route:
            return self._rest(route)
        if url.path == f"/wp-content/plugins/{SLUG}/{README}" and MODE not in ("assets", "assets_fixed", "libs"):
            return self._send(200, readme())
        if url.path == "/":
            return self._send(200, home(), "text/html; charset=utf-8")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
