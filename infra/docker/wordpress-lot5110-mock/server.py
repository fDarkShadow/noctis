#!/usr/bin/env python3
# Mock of the WordPress plugins of CVE-2024-52454 (GoQMieruca), -52455 (GoQSmile), -52456 (Awesome Studio),
# -52457 (Youneeq Recommendations) and -52458 (TM Islamic Helper). MOCK_PRODUCT picks one.
# MOCK_MODE: vuln, patched, other (another product), escaped (affected release, q escaped), noreadme (flaw present,
# readme blocked), echo (page printing the request raw, product absent).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "goqmieruca")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# Set by the image: inventories override MOCK_MODE with the other modes on either image.
PATCHED_IMAGE = os.environ.get("MOCK_IMAGE", "patched") == "patched"

PRODUCTS = {
    # slug: (name, affected readme version, later version)
    "goqmieruca": ("GoQMieruca", "1.0.6", "1.0.7"),
    "goqsmile": ("GoQSmile", "1.0.1", "1.0.2"),
    "awesome-studio": ("Awesome Studio", "2.4.4", "2.4.5"),
    "youneeq-panel": ("Youneeq Recommendations", "3.0.7", "3.0.8"),
    "tm-islamic-helper": ("TM Islamic Helper", "1.0.1", "1.0.2"),
}
TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = FIXED_VERSION if PATCHED_IMAGE else VULN_VERSION
README = f"/wp-content/plugins/{PRODUCT}/readme.txt"


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 0.1\n\n== Changelog ==\n\n= 0.1 =\n* First release\n"
    # Awesome Studio and TM Islamic Helper name no version in their Stable tag.
    tag = {"awesome-studio": "trunk", "tm-islamic-helper": "pray times"}.get(PRODUCT, VERSION)
    return f"=== {TITLE} ===\nStable tag: {tag}\n\n== Changelog ==\n\n= {VERSION} =\n* Changes\n"


def slashed(value):
    # WordPress adds a backslash before quotes in the request values.
    return value.replace('"', '\\"')


def home(query):
    words = query.get("q", [""])[0]
    if MODE == "echo":
        return f'<html><body><p>name="q" type="search" value="{slashed(words)}" youneeq</p></body></html>'
    if MODE == "other" or PRODUCT != "youneeq-panel":
        return "<html><body>Home</body></html>"
    value = slashed(words)
    if MODE == "escaped" or PATCHED_IMAGE:
        value = html.escape(value)
    return ('<html><head><script src="/wp-content/plugins/youneeq-panel/js/youneeq-lib.min.js"></script></head><body>'
            f'<section class="widget widget_youneeq_search"><form class="search-form">'
            f'<input id="-query-0" class="search-field" placeholder="Search" name="q" type="search" value="{value}" />'
            "</form></section></body></html>")


def ajax(query):
    if PRODUCT != "tm-islamic-helper" or MODE == "other" or query.get("action", [""])[0] != "tmpray_show_shortcode_single":
        return None
    pref = slashed(query.get("pref", [""])[0])
    if PATCHED_IMAGE:
        pref = html.escape(pref)
    return f'[praytime_single pref="{pref}"]'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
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
        query = parse_qs(url.query)
        if path == README and MODE not in ("noreadme", "echo"):
            return self._send(200, readme(), "text/plain")
        if path == "/wp-admin/admin-ajax.php":
            if MODE == "echo":
                return self._send(200, f'<p>you sent {query.get("pref", [""])[0]}</p>')
            body = ajax(query)
            return self._send(200, body) if body is not None else self._send(400, "0")
        if path == "/":
            return self._send(200, home(query))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
