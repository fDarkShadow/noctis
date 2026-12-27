#!/usr/bin/env python3
# Mock of the WordPress plugins of CVE-2024-10152 (Simple Certain Time to Show Content), -10483 (Simple:Press),
# -12321 (WC Affiliate), -12400 and -11356 (TourMaster) and -12633 (JoomSport). MOCK_PRODUCT picks one.
# MOCK_MODE: vuln, patched, other (another product's readme), and for Simple:Press: noreadme (members list only),
# nomembers (readme only), escaped (affected readme, quote escaped), echo (a page printing
# the query raw, plugin absent).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "sc")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# Set by the image: inventories override MOCK_MODE with the other modes on either image.
PATCHED_IMAGE = os.environ.get("MOCK_IMAGE", "patched") == "patched"

PRODUCTS = {
    # key: (slug, name, affected version, fixed version)
    "sc": ("simple-certain-time-to-show-content", "Simple Certain Time to Show Content", "1.2.1", "1.3.1"),
    "wa": ("wc-affiliate", "WC Affiliate", "2.3.9", "2.4"),
    "tm": ("tourmaster", "TourMaster", "5.3.4", "5.3.5"),
    "js": ("joomsport-sports-league-results-management", "JoomSport", "5.6.17", "5.6.18"),
    "sp": ("simplepress", "Simple:Press", "6.10.10", "6.10.11"),
}
SLUG, NAME, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
# MOCK_VERSION overrides the announced version (a second CVE of the same plugin).
VERSION = os.environ.get("MOCK_VERSION") or (FIXED_VERSION if PATCHED_IMAGE else VULN_VERSION)
README = f"/wp-content/plugins/{SLUG}/readme.txt"


def readme():
    name, version = NAME, VERSION
    if MODE == "other":
        name, version = "Some Other Product", "0.1"
    return f"=== {name} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Changes\n"


def members_page(value):
    # WordPress and the plugin add backslashes before the quote (observed: three); the fix escapes it as &#039;.
    fixed = PATCHED_IMAGE or MODE == "escaped"
    value = html.escape(value, quote=False).replace("'", "\\\\\\&#039;" if fixed else "\\\\\\'")
    css = f"{PREFIX}/wp-content/plugins/{SLUG}/resources/css/sp.css"
    return (f"<html><head><link rel='stylesheet' href='{css}'></head><body>"
            f"<input type='text' class='spControl' name='msearch' id='msearch' size='30' value='{value}' /></body></html>")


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
        if path == README and MODE not in ("noreadme", "echo"):
            return self._send(200, readme(), "text/plain")
        if PRODUCT == "sp" and path == "/forum/members/":
            value = parse_qs(url.query).get("msearch", [""])[0]
            if MODE == "echo":
                return self._send(200, f"<html><body><input name='msearch' value='{value}' /></body></html>")
            if MODE not in ("nomembers", "other"):
                return self._send(200, members_page(value))
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
