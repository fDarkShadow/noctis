#!/usr/bin/env python3
"""WordPress plugin mock for the lot 6360 tests.

MOCK_PRODUCT picks the plugin, MOCK_PREFIX installs WordPress in a subdirectory. MOCK_VARIANT: "other" is another
product that answers on the same paths, "noreadme" hides the readme, "nopage" (VikRentItems) has no shortcode page.
"""
import html
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "vri")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")

# slug, readme, last affected release, first fixed (or hypothetical later) release
PLUGINS = {
    "commenting": ("comments-secretary", "\ufeff=== comments-secretary ===\r\rStable tag: {v}\r\r== Changelog ==\r\r= 1.0 =\r", "1.3.2", "1.4.0"),
    "vri": ("vikrentitems", "=== VikRentItems Flexible Rental Management System ===\nStable tag: {v}\n\n== Changelog ==\n\n= {v} =\n", "1.2.0", "1.2.1"),
    "seolinks": ("seo-links-interlinking", "=== SEO Links Interlinking ===\nStable tag: {v}\n\n== Changelog ==\n\n= {v} =\n", "1.7.9.9.1", "1.7.9.9.2"),
    "ixml": ("ixml", "=== Plugin Name ===\nContributors: iCount, bestwebsoft\nStable tag: trunk\n\n== Description ==\nThis plugin allows creation of XML sitemaps.\n\n== Changelog ==\n= {v} =\n*Updated menu links\n= 0.1 =\n", "0.6", "0.7"),
    "starred": ("starred-review", "=== Starred Review ===\nStable tag: {v}\n", "1.4.2", "1.5"),
}
SLUG, README, AFFECTED, FIXED = PLUGINS[PRODUCT]
README_PATH = f"{PREFIX}/wp-content/plugins/{SLUG}/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        delto = query.get("delto", [""])[0]
        if VARIANT == "other":
            # A catch-all that echoes the parameter and serves another product's readme.
            if url.path.endswith("readme.txt"):
                return self._send(200, "=== Other Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            return self._send(200, f'<html><input value="{delto}" /></html>')
        if url.path == README_PATH and VARIANT != "noreadme":
            version = AFFECTED if VULN_MODE else FIXED
            return self._send(200, README.format(v=version), "text/plain; charset=UTF-8")
        if PRODUCT == "vri" and VARIANT != "nopage":
            host = self.headers.get("Host", "localhost")
            if url.path == f"{PREFIX}/index.php" and query.get("rest_route") == ["/wp/v2/pages"]:
                link = f"http://{host}{PREFIX}/rentals/"
                return self._send(200, json.dumps([{"link": link}]).replace("/", "\\/"), "application/json")
            if url.path == f"{PREFIX}/rentals/" and query.get("task") == ["deliverymap"]:
                # As on PHP 8, the view fails when the requested item does not exist.
                if query.get("elemid") != ["3"]:
                    return self._send(500, "There has been a critical error on this website.")
                # Tags are removed from the value; only the fixed release escapes its quotes.
                value = re.sub(r"<[^>]*>", "", delto)
                if not VULN_MODE:
                    value = html.escape(value)
                return self._send(
                    200,
                    '<div id="vripanel">\n<div class="vrideliveryinsaddr">\n'
                    f'<input type="text" name="deliveryTo" id="deliveryTo" value="{value}" size="30"/>\n'
                    "</div>\n</div>\n",
                )
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
