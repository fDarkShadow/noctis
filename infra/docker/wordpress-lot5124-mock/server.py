#!/usr/bin/env python3
# Mock of the WordPress extensions of CVE-2024-54344 (WP Quick Shop), -54347 (FloristPress), -54350 (hmd theme),
# -54358 (3D Avatar User Profile) and -54364 (Feedpress Generator). MOCK_PRODUCT picks one.
# MOCK_MODE: vuln, patched, other (another product's version file), and for Feedpress Generator: noreadme (widget page
# flaw, readme blocked), noendpoint (affected readme, widget page absent), escaped (value escaped, run on the patched image),
# echo (a page printing the query raw, product absent).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "qs")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# Set by the image: inventories override MOCK_MODE with the other modes on either image.
PATCHED_IMAGE = os.environ.get("MOCK_IMAGE", "patched") == "patched"

PRODUCTS = {
    # key: (slug, name, affected version, later version)
    "qs": ("wp-quick-shop", "WP Quick Shop", "1.3.1", "1.3.2"),
    "fp": ("bakkbone-florist-companion", "FloristPress", "7.2.0", "7.3.0"),
    "hm": ("hmd", "hmd theme", "2.0", "2.1"),
    "av": ("3d-avatar-user-profile", "3D Avatar User Profile", "1.0.0", "1.0.1"),
    "fg": ("feedpress-generator", "Feedpress Generator", "1.2.1", "1.2.2"),
}
SLUG, NAME, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = FIXED_VERSION if PATCHED_IMAGE else VULN_VERSION
THEME = PRODUCT == "hm"
VERSION_FILE = f"/wp-content/themes/{SLUG}/style.css" if THEME else f"/wp-content/plugins/{SLUG}/readme.txt"


def version_file():
    name, version = NAME, VERSION
    if MODE == "other":
        name, version = "Some Other Product", "0.1"
    if THEME:
        theme = "hmd" if name == NAME else name
        return f"/*\nTheme Name: {theme}\nAuthor: HJYL\nVersion: {version}\n*/\n"
    return f"=== {name} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Changes\n"


def widget_page(value):
    # WordPress adds a backslash before quotes in the request values.
    value = value.replace('"', '\\"')
    if MODE in ("escaped", "patched"):
        value = html.escape(value)
    asset = f"{PREFIX}/wp-content/plugins/{SLUG}/assets/css/widget.min.css"
    return (f"<html><head><link rel='stylesheet' href='{asset}'></head><body><div class=\"wrapper\">"
            f'<div class="container scroll-{value}"></div></div></body></html>')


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
        if path == "/" and PRODUCT == "fg" and query.get("name") == ["feeds-widget"]:
            value = query.get("scroll_bar_dir", ["ver"])[0]
            if MODE == "echo":
                return self._send(200, f'<html><body>You asked for <div class="container scroll-{value}"></div></body></html>')
            if MODE not in ("noendpoint", "other"):
                return self._send(200, widget_page(value))
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
