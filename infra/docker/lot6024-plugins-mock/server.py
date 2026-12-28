#!/usr/bin/env python3
"""WordPress plugins of CVE-2025-15697, -22263, -22264, -22282 and -22283.

PRODUCT: dictionary, wpqc, getsocial, globalgallery or ezfc. MODE: vuln (last affected version), patched (first
version outside the CVE range). PREFIX: subdirectory WordPress is installed in. OTHER: another product under the same
paths. SOURCE (paid plugins): readme (default), assets (home page only), both, or libs (only bundled libraries and
files carrying the WordPress version). BLOCK: the PHP scripts answer 403 (all, or "search" for search-word.php only). ESCAPE: the term is HTML-escaped (always in patched mode).
VERSION_OVERRIDE: version to publish instead of the MODE one.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "dictionary")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER")
BLOCK = os.environ.get("BLOCK")
ESCAPE = os.environ.get("ESCAPE") or not VULN
SOURCE = os.environ.get("SOURCE", "readme")

# product: (slug, readme name, contributor, last affected, first unaffected, asset path)
PRODUCTS = {
    "dictionary": ("dictionary", "Dictionary", "ajayver", "1.0", "1.1", None),
    "wpqc": ("wp-query-creator", "WP Query Creator", "tarakpatel18", "1.0", "1.1", None),
    "getsocial": ("getsocial", "GetSocial", "riyaznet", "2.0.1", "2.0.2", None),
    "globalgallery": ("global-gallery", "Global Gallery", "LCweb", "8.8.0", "8.8.1", "css/frontend.min.css"),
    "ezfc": ("ez-form-calculator-premium", "ez Form Calculator Premium", "keksdieb", "2.14.1.2", "2.15",
             "style-frontend.css"),
}
SLUG, NAME, AUTHOR, AFFECTED, FIXED, ASSET = PRODUCTS[PRODUCT]
VERSION = os.environ.get("VERSION_OVERRIDE") or (AFFECTED if VULN else FIXED)
if OTHER:
    NAME, AUTHOR = "Bookstore", "someone"
BASE = f"{PREFIX}/wp-content/plugins/{SLUG}/"


def readme():
    if PRODUCT == "getsocial":
        return (f"=== {NAME} ===\nContributors: {AUTHOR}\nStable tag: trunk\n\n== Changelog ==\n"
                f"= {VERSION} =\n* Minor bug fixes\n\n= 1.7.5 =\n* Fixed an issue\n")
    return f"=== {NAME} ===\nContributors: {AUTHOR}\nStable tag: {VERSION}\n"


def home():
    wp = "6.5.5"
    base = f"{PREFIX}/wp-content/plugins/bookstore/" if OTHER else BASE
    links = [f"{PREFIX}/wp-includes/css/dist/block-library/style.min.css?ver={wp}"]
    if ASSET and SOURCE in ("assets", "both"):
        links.append(f"{base}{ASSET}?ver={VERSION}")
    if ASSET and SOURCE != "readme":
        # bundled libraries and a file without a version of its own
        links += [f"{base}assets/css/font-awesome.min.css?ver=1.0.1", f"{base}js/lightbox/lc-lightbox.min.js?ver=1.3.9",
                  f"{base}assets/css/opentip.css?ver={wp}"]
    tags = "".join(f"<link rel='stylesheet' href='{u}' media='all' />\n" for u in links)
    return f'<html><head><meta name="generator" content="WordPress {wp}" />\n{tags}</head><body>Home</body></html>'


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
        if path == f"{PREFIX}/":
            self._send(200, home())
        elif path == BASE + "readme.txt" and SOURCE in ("readme", "both"):
            self._send(200, readme(), "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path = urlsplit(self.path).path
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        field = {BASE + "search-word.php": "term", BASE + "show-random.php": "word_override"}.get(path)
        if PRODUCT != "dictionary" or field is None or OTHER:
            self._send(404, "Not found", "text/plain")
        elif BLOCK and (BLOCK != "search" or field == "term"):
            self._send(403, "Forbidden", "text/plain")
        else:
            word = form.get(field, [""])[0]
            if ESCAPE:
                word = html.escape(word)
            self._send(200, f"<p>Word <strong>{word}</strong> was not found :(</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
