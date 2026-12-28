#!/usr/bin/env python3
"""WordPress mock for Bulk Page Stub Creator, Contact Form vCard Generator, Better Customer List, Nasa Core
and Terms Dictionary (MOCK_PRODUCT)."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "terms")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# slug, readme name, title, vulnerable version, patched version
PRODUCTS = {
    "bulk": ("bulk-page-stub-creator", "readme.txt", "Bulk Page Stub Creator", "1.1", "1.2.0"),
    "vcard": ("contact-form-vcard-generator", "readme.txt", "Contact Form vCard Generator", "2.4", "2.5"),
    "wbcl": ("woo-better-customer-list", "readme.txt", "Better Customer List for WooCommerce", "1.2.3", "1.2.4"),
    "nasa": ("nasa-core", "readme.txt", "Nasa Core", "6.4.4", "6.4.5"),
    "terms": ("terms-dictionary", "Readme.txt", "Terms Dictionary", "1.5.1", "1.5.2"),
}
SLUG, README, TITLE, OLD, NEW = PRODUCTS[PRODUCT]
VERSION = OLD if VULN else NEW
if VARIANT == "other":
    TITLE = "Another Plugin"


def readme():
    if PRODUCT == "terms":
        # the real readme has no Stable tag and plain changelog lines
        return "=== %s === \nContributors: Somonator\n\n== Changelog ==\n1.0 Release\n%s Fix\n" % (TITLE, VERSION)
    if VARIANT == "first":
        return ("=== Plugin Name ===\nStable tag: 1.0\n\nBulk create page stubs by providing titles.\n\n"
                "== Changelog ==\n\n= 1.0 =\n* First\n")
    return "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Update\n\n= 1.0 =\n* First\n" % (TITLE, VERSION, VERSION)


def form(query):
    value = query.get("terms_s", [""])[0]
    if VULN:
        value = value.replace("\\", "\\\\").replace('"', '\\"')  # WordPress slashes $_GET, nothing escapes it
    else:
        value = html.escape(value, quote=True)
    return ('<div class="dictionary"><form class="terms_search"><input type="hidden" name="page_id" value="4">'
            '<input type="text" name="terms_s" value="%s" required><input type="submit" value="search"></form></div>'
            % value)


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
        if not url.path.startswith(PREFIX):
            return self._send(404, "Not found")
        path, query = url.path[len(PREFIX):] or "/", parse_qs(url.query)
        if path == "/wp-content/plugins/%s/%s" % (SLUG, README):
            return self._send(200, readme(), "text/plain")
        page = PRODUCT == "terms" and VARIANT != "nopage"
        if path != "/":
            return self._send(404, "Not found")
        if query.get("rest_route") == ["/wp/v2/pages"]:
            items = []
            if page:
                link = "http://%s%s/?page_id=4" % (self.headers.get("Host"), PREFIX)
                items = [{"link": link, "content": {"rendered": form({})}}]
            return self._send(200, json.dumps(items), "application/json")
        if page and query.get("page_id") == ["4"]:
            return self._send(200, "<html><body>%s</body></html>" % form(query))
        return self._send(200, "<html><body><p>Home</p></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
