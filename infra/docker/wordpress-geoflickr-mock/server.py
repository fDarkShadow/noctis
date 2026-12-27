#!/usr/bin/env python3
# Mock of the WordPress plugins of CVE-2024-54339 (geoFlickr), -54340 (Simple Presenter), -54341 (LabelGrid Tools),
# -54342 (STAGGS) and -54343 (Connect Contact Form 7 to Constant Contact). MOCK_PRODUCT picks one.
# MOCK_MODE: vuln, patched, other (another product's readme), and for geoFlickr noreadme (version file blocked),
# norest (REST closed), inactive (affected release installed but not active), echo (page printing the query raw,
# plugin absent), escaped (affected release, map page printing the value escaped).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "gf")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# Set by the image: inventories override MOCK_MODE with the other modes on either image.
PATCHED_IMAGE = os.environ.get("MOCK_IMAGE", "patched") == "patched"

PRODUCTS = {
    # key: (slug, readme file, readme header, affected version, later version)
    "gf": ("geoflickr", "readme.txt", '=== GeoFlickr ===', "1.3", "1.4"),
    "sp": ("simple-presenter", "README.txt", '=== Simple Presenter ===', "1.5.1", "1.5.2"),
    "lg": ("label-grid-tools", "README.txt", '=== LabelGrid Tools ===', "1.3.58", "1.3.59"),
    "st": ("staggs", "README.txt", '=== Staggs - Product Configurator Toolkit ===', "2.0.0", "2.1.0"),
    "cc": ("connect-contact-form-7-to-constant-contact-v3", "README.txt", '=== Connect Contact Form 7 to Constant Contact ===', "1.4", "1.5"),
}
SLUG, README, HEADER, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = FIXED_VERSION if PATCHED_IMAGE else VULN_VERSION
VERSION_FILE = f"/wp-content/plugins/{SLUG}/{README}"
# Simple Presenter and LabelGrid style: current releases may say "trunk".
STABLE = "trunk" if PRODUCT == "lg" else VERSION


def version_file():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 0.1\n\n== Changelog ==\n\n= 0.1 =\n* First release\n"
    return f"{HEADER}\nStable tag: {STABLE}\n\n== Changelog ==\n\n= {VERSION} =\n* Changes\n"


def map_page(value):
    # WordPress adds a backslash before quotes in the request values.
    value = value.replace('"', '\\"')
    if MODE == "escaped":
        value = html.escape(value)
    if MODE == "patched" or PATCHED_IMAGE:
        value = ""  # 1.4 drops the value without a valid nonce
    return ('<html><body><div id="geoflickr_map"></div><script type="text/javascript">\n'
            f'var flickr_id = "{value}";\ngeoflickr_init(flickr_api_key, flickr_id);\n</script></body></html>')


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
        url = urlsplit(self.path)
        path = unquote(url.path)
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if path == VERSION_FILE and MODE not in ("noreadme", "echo"):
            return self._send(200, version_file(), "text/plain")
        query = parse_qs(url.query)
        if PRODUCT == "gf":
            return self.geoflickr(path, query)
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")

    def geoflickr(self, path, query):
        route = query.get("rest_route", [""])[0]
        if path == "/" and route:
            if MODE in ("norest", "other", "echo"):
                return self._send(401, '{"code":"rest_cannot_access"}', "application/json")
            slug = "sample-page" if route.endswith("/pages") else "hello-world"
            link = f"http://wordpress.example{PREFIX}/{slug}/".replace("/", "\\/")
            return self._send(200, f'[{{"link":"{link}"}}]', "application/json")
        single = path in ("/sample-page/", "/hello-world/") or (path == "/" and ("p" in query or "page_id" in query))
        if not single and path != "/":
            return self._send(404, "Not found")
        value = query.get("geoflickr_id", [""])[0]
        if MODE == "echo":
            return self._send(200, f"<html><body>You asked for {value}</body></html>")
        if single and value and MODE not in ("inactive", "other"):
            return self._send(200, map_page(value))
        return self._send(200, "<html><body>A post</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
