#!/usr/bin/env python3
# Mock of five WordPress plugins with cross-site scripting flaws found by their version: YITH Custom Login
# (CVE-2024-8665), YITH WooCommerce Product Add-Ons (CVE-2024-35680), GTM Server Side (CVE-2024-8712), Kodex Posts likes
# (CVE-2024-8713) and SliceWP (CVE-2024-8714). MOCK_PRODUCT picks one. MOCK_MODE: vuln, patched, other (another
# plugin's readme), catchall (every path answers the same page), oldlayout (old releases: the readme under its other
# file name, and for GTM the older description). Kodex has no fixed release: its "patched" 2.5.1 is
# made up to exercise the upper bound.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "yith")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

PLUGINS = {
    "yith": ("yith-custom-login", "readme.txt", "YITH Custom Login", "1.7.3", "1.7.4"),
    "ypa": ("yith-woocommerce-product-add-ons", "readme.txt", "YITH WooCommerce Product Add-Ons", "4.9.2", "4.9.3"),
    "gtm": ("gtm-server-side", "README.txt", "GTM Server Side", "2.1.19", "2.1.20"),
    "kodex": ("kodex-posts-likes", "readme.txt", "Kodex Posts likes", "2.5.0", "2.5.1"),
    "slice": ("slicewp", "readme.txt", "SliceWP Affiliates", "1.1.20", "1.1.21"),
}
SLUG, README, TITLE, VULN_VERSION, FIXED_VERSION = PLUGINS[PRODUCT]
VERSION = FIXED_VERSION if MODE == "patched" else VULN_VERSION


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n* First release\n"
    if PRODUCT == "gtm":  # the real README.txt is headed "Plugin Name"
        head = "=== Plugin Name ===\nContributors: gtmserver,bukashk0zzz\nStable tag: " + VERSION + "\n"
        if MODE != "oldlayout":
            head += "\nThe GTM Server Side plugin by stape.io.\n"
    else:
        head = "=== " + TITLE + " ===\nStable tag: " + VERSION + "\n"
    return head + "\n== Changelog ==\n\n= " + VERSION + " =\n* Changes\n"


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
        path = urlsplit(self.path).path
        page = "<!DOCTYPE html><html><head><title>Home</title></head><body><p>Home</p></body></html>"
        if MODE == "catchall":
            return self._send(200, page)
        name = README
        if MODE == "oldlayout":
            name = "README.txt" if README == "readme.txt" else README
        if path == PREFIX + "/wp-content/plugins/" + SLUG + "/" + name:
            return self._send(200, readme(), "text/plain")
        if path == PREFIX + "/":
            return self._send(200, page)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
