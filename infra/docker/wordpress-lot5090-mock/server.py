#!/usr/bin/env python3
# Mock of the WordPress plugins and themes of CVE-2024-49240 (AB Categories Search Widget), -49248 (Ad Inserter),
# -49268 (Disconnected theme), -49269 (my flatonica theme) and -49276 (Clio Grow). MOCK_PRODUCT picks one.
# MOCK_MODE: vuln, patched, other (another product's readme), escaped (affected release, search words escaped),
# noreadme (search flaw present, version file blocked), echo (page printing the query raw, product absent).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "ab")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# Set by the image: inventories override MOCK_MODE with the other modes on either image.
PATCHED_IMAGE = os.environ.get("MOCK_IMAGE", "patched") == "patched"

PRODUCTS = {
    # key: (kind, slug, name, affected version, later version)
    "ab": ("plugins", "ab-categories-search-widget", "AB Categories Search Widget", "0.2.5", "0.2.6"),
    "ai": ("plugins", "ad-inserter", "Ad Inserter - Ad Manager & AdSense Ads", "2.7.37", "2.7.38"),
    "dc": ("themes", "disconnected", "Disconnected", "1.3.0", "1.3.1"),
    "fl": ("themes", "my-flatonica", "my flatonica", "0.0.8", "0.0.9"),
    "cg": ("plugins", "clio-grow-form", "Clio Grow", "1.0.2", "1.0.3"),
}
KIND, SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = FIXED_VERSION if PATCHED_IMAGE else VULN_VERSION
VERSION_FILE = f"/wp-content/{KIND}/{SLUG}/" + ("readme.txt" if KIND == "plugins" else "style.css")


def version_file():
    if MODE == "other":
        if KIND == "themes":
            return "/*\nTheme Name: Some Other Theme\nVersion: 0.0.1\n*/\n"
        return "=== Some Other Plugin ===\nStable tag: 0.1\n\n== Changelog ==\n\n= 0.1 =\n* First release\n"
    if KIND == "themes":
        return f"/*\nTheme Name: {TITLE}\nVersion: {VERSION}\n*/\n"
    return f"=== {TITLE} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Changes\n"


def search_page(words):
    # WordPress adds a backslash before quotes in the request values.
    slashed = words.replace('"', '\\"')
    if MODE in ("escaped", "patched"):
        slashed, words = html.escape(slashed), html.escape(words)
    if MODE == "echo":
        return f"<html><body>You asked for value=\"{slashed}\" name=\"s\" <strong>'{words}'</strong> \"{words}\"</h2></body></html>"
    head = f"<html><head><link rel='stylesheet' href='{PREFIX}/wp-content/{KIND}/{SLUG}/style.css'></head><body>"
    if MODE == "other":
        return head.replace(SLUG, "some-other") + "</body></html>"
    if PRODUCT == "ab":
        return head + f'<form><input type="search" value="{slashed}" name="s" title="Search" /><input type="hidden" name="absc_mode" value="" /></form></body></html>'
    if PRODUCT == "dc":
        return head + f"<ul><li><p>Sorry, nothing for <strong>'{words}'</strong>.</p></li></ul></body></html>"
    if PRODUCT == "fl":
        return head + f'<h2>Search results for "{words}"</h2></body></html>'
    return head + f"<h2>Search results for &#8220;{html.escape(words)}&#8221;</h2></body></html>"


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
        if path == "/" and "s" in query:
            return self._send(200, search_page(query["s"][0]))
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
