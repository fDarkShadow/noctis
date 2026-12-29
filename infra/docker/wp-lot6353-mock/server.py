#!/usr/bin/env python3
"""WordPress mock for the WP Twitter Auto Publish, Customer Reviews Collector, LiteSpeed Cache and Mang Board tests.

LOT_PRODUCT  twitter, crc, litespeed or mangboard.
LOT_MODE     vuln (last affected release) or patched (first fixed one).
LOT_VARIANT  other: the readme of another plugin. noboard (mangboard): no page holds a board.
             plain (mangboard): plain permalinks, the REST API only answers on ?rest_route=.
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "twitter")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")

# product -> (slug, readme title, last affected, first fixed)
PLUGINS = {
    "twitter": ("twitter-auto-publish", "WP Twitter Auto Publish", "1.7.4", "1.7.5"),
    "crc": ("customer-reviews-collector-for-woocommerce", "Customer Reviews Collector for WooCommerce", "4.6.1", "4.6.2"),
    "litespeed": ("litespeed-cache", "LiteSpeed Cache", "7.5.0.1", "7.6"),
    "mangboard": ("mangboard", "Mang Board WP", "2.3.1", "2.3.2"),
}


def readme():
    _, title, old, new = PLUGINS[PRODUCT]
    version = old if VULN else new
    if VARIANT == "other":
        title = "Another Plugin"
    head = "=== %s ===\nContributors: x\n" % title
    if PRODUCT == "crc":
        return head + "WC tested up to: 8.0.2Stable tag: %s\nLicense: GPLv2 or later\n" % version
    body = head + "Stable tag: %s\n\n== Changelog ==\n\n" % version
    if PRODUCT == "mangboard":
        return body + "= 2.3.8 (%s) =\n* change\n" % version
    return body + "= %s =\n* change\n" % version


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
        slug = PLUGINS[PRODUCT][0]
        board = PRODUCT == "mangboard" and VARIANT not in ("noboard", "other")
        if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
            return self._send(200, readme(), "text/plain")
        plain = VARIANT == "plain"
        rest = url.path == "/" and parse_qs(url.query).get("rest_route") == ["/wp/v2/pages"]
        if board and (rest if plain else url.path == "/wp-json/wp/v2/pages"):
            link = ("http://%s/board/" % self.headers.get("Host")).replace("/", "\\/")
            return self._send(200, '[{"link":"%s"}]' % link, "application/json")
        if board and url.path == "/board/":
            return self._send(200, self.board(parse_qs(url.query).get("mp", [""])[0]))
        return self._send(404, "Not found", "text/plain")

    def board(self, mp):
        text = ""
        try:
            for pair in base64.b64decode(mp).decode().split("&"):
                key, _, value = pair.partition("=")
                if key == "search_text":
                    text = value
        except ValueError:
            pass
        if not VULN:
            text = text.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")
        return ('<html><body><div class="mb-board"><script type="text/javascript">'
                'mb_options["search_field"]\t\t= "";mb_options["search_text"]\t\t\t= "%s";'
                '</script></div></body></html>' % text)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
