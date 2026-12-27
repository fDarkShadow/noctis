#!/usr/bin/env python3
"""WordPress mock: plugin readme.txt files, and the custom 404 page of 404 Solution.

PRODUCT picks the plugin. MOCK_MODE: vuln, patched, readme (vulnerable readme, default theme 404 page) or
absent (WordPress without the plugin).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

PRODUCTS = {
    "solution404": ("404-solution", "404 Solution", "2.35.19", "2.35.20"),
    "gdbba": ("gd-bbpress-attachments", "GD bbPress Attachments", "4.7.2", "4.7.3"),
    "schemaapp": ("schema-app-structured-data-for-schemaorg", "Schema App Structured Data", "2.2.4", "2.2.5"),
    "ebookstore": ("ebook-store", "Ebook Store", "5.8002", "5.8003"),
    "accounting": ("accounting-for-woocommerce", "Accounting for WooCommerce", "1.6.6", "1.6.7"),
}

MODE = os.environ.get("MOCK_MODE") or os.environ.get("WP_MODE", "patched")
SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[os.environ.get("PRODUCT", "solution404")]
VERSION = FIXED_VERSION if MODE == "patched" else VULN_VERSION
STABLE = "trunk" if SLUG == "gd-bbpress-attachments" else VERSION
README = ("\ufeff" if SLUG.startswith("schema-app") else "") + "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* maintenance release\n" % (TITLE, STABLE, VERSION)
CUSTOM_404 = SLUG == "404-solution" and MODE in ("vuln", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/%s/readme.txt" % SLUG and MODE != "absent":
            self._send(200, README, "text/plain")
        elif CUSTOM_404 and url.path == "/not-found/":
            self._suggestions(url.query)
        elif CUSTOM_404 and url.path.startswith("/noctis-"):
            self._send(301, "", headers=[("X-Redirect-By", "404-solution/404-solution.php"),
                                         ("Location", "http://%s/not-found/" % self.headers.get("Host", "localhost"))])
        elif url.path == "/":
            self._send(200, "<html><body>Blog</body></html>")
        else:
            self._send(404, "<html><body>Page not found</body></html>")

    def _suggestions(self, query):
        if "abj404_solution_REQUEST_URI=" not in self.headers.get("Cookie", ""):
            self._send(200, "<html><body><!-- No 404 was detected. --></body></html>")
            return
        # vuln: the query is decoded twice and printed raw. patched: printed escaped.
        shown = unquote(unquote(query)) if MODE == "vuln" else html.escape(query)
        self._send(200, '<html><body><div class="suggest-404s"><ol><li>'
                        '<a href="/sample-page/?%s" title="Sample Page">Sample Page</a></li></ol></div></body></html>' % shown)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
