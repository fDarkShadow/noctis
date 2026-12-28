#!/usr/bin/env python3
"""Mock of five WordPress plugins (CVE-2025-23888, -23889, -23894, -23903, -23904).

WP_PLUGIN  cpe | fg | flickr | labels | rebrand
WP_MODE    vuln     readme of the last published (affected) release
           patched  readme of a later release
           other    the same path holds the readme of another product
           catchall unrelated server: echoes the requested path on every URL
WP_PREFIX  optional directory the site lives under (e.g. /blog)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PLUGIN = os.environ.get("WP_PLUGIN", "cpe")
MODE = os.environ.get("WP_MODE", "patched")
PREFIX = os.environ.get("WP_PREFIX", "")
PATCHED = MODE == "patched"
BASE = "/wp-content/plugins"


def readme():
    if PLUGIN == "cpe":
        later = "0.7 - January 2nd, 2030\n------------------------\n* Escape output\n\n" if PATCHED else ""
        return ("custom-page-extensions/readme.txt",
                "=== Custom Page Extensions ===\r\nTested up to: 3.2.1\r\nStable tag: trunk\r\n\r\n== Changelog ==\r\n\r\n"
                + later.replace("\n", "\r\n") + "0.6 - July 17th, 2011\r\n---------------------\r\n* Now compatible with WordPress 3.2+.\r\n")
    if PLUGIN == "fg":
        later = "= 1.0.3 =\n* Escape output\n\n" if PATCHED else ""
        return ("foogallery-captions/README.txt",
                "=== FooGallery Captions ===\nStable tag: trunk\n\n== Changelog ==\n\n" + later
                + "= 1.0.1 =\n* Alt text\n\n= 1.0.0 =\n* Initial release\n")
    if PLUGIN == "flickr":
        return ("wp-flickr-press/readme.txt",
                f"=== wp-flickr-press ===\nTested up to: 4.9\nStable tag: {'2.6.5' if PATCHED else '2.6.4'}\n")
    if PLUGIN == "labels":
        return ("local-shipping-labels-for-woocommerce/README.txt",
                f"=== Local Shipping Labels for WooCommerce ===\nStable tag: {'1.0.1' if PATCHED else '1.0.0'}\n")
    later = "= 1.1 - 2030-01-02 =\n* Escape output\n\n" if PATCHED else ""
    return ("rebrand-fluent-forms/readme.txt",
            "=== Rebrand Fluent Forms ===\nTested up to: 5.9\n\n1.0 [ 04 feb 2022 ]\n\n= Minimum Requirements =\n\n"
            "== Changelog ==\n" + later + "= 1.0 - 2021-12-23 =\n* Initial release\n")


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
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, f"<html><body>{path}\nStable tag: 0.1\n= 0.1 =\n0.1 - May</body></html>")
        name, text = readme()
        if path == f"{PREFIX}{BASE}/{name}":
            if MODE == "other":
                text = "=== Another Plugin ===\nStable tag: 0.1\n\n== Changelog ==\n\n= 0.1 =\n0.1 - May 1st\n"
            return self._send(200, text, "text/plain")
        return self._send(200 if path == f"{PREFIX}/" else 404, "<html><body>WordPress</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
