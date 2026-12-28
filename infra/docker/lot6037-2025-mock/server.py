#!/usr/bin/env python3
"""WordPress products of CVE-2025-22680, -22682, -22684, -22687 and -22692.

PRODUCT: adinserter, hesabfa, wpbase, tuaug4 or sponsered. MODE: vuln (last affected release) or patched (first release
outside the CVE range; Tuaug4 has none, so its patched mode is a fixed 1.5 that escapes the term). PREFIX: subdirectory
WordPress is installed in. OTHER: another product under the same paths. SEARCH=off: the theme is installed but not
active (tuaug4). STALE: the WP BASE readme has "Stable tag: trunk". CATCHALL: every path answers the same page that echoes the query escaped.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "adinserter")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER")
SEARCH = os.environ.get("SEARCH") != "off"
CATCHALL = os.environ.get("CATCHALL")
STALE = os.environ.get("STALE")

# product: (slug, readme file, readme title, last affected, first outside the range)
PLUGINS = {
    "adinserter": ("ad-inserter-pro", "readme.txt", "Ad Inserter Pro", "2.7.39", "2.8.0"),
    "hesabfa": ("hesabfa-accounting", "README.txt", "Hesabfa Accounting", "2.1.2", "2.1.3"),
    "wpbase": ("wp-base-booking-of-appointments-services-and-events", "readme.txt",
               "WP BASE Booking of Appointments, Services and Events", "5.0.0", "5.1.0"),
    "sponsered": ("sponsered-link", "readme.txt", "Sponsered Link", "4.0", "6.1"),
}


def readme():
    _, _, title, last, fixed = PLUGINS[PRODUCT]
    version = last if VULN else fixed
    if OTHER:
        title = "Bookstore"
    # the patched Ad Inserter readme keeps an old Stable tag: the changelog heading must win
    tag = last if PRODUCT == "adinserter" else version
    # WP BASE writes its changelog headings "= V5.0.0 December 19, 2024 ="
    heading = f"V{version} December 19, 2024" if PRODUCT == "wpbase" else version
    if PRODUCT == "wpbase" and STALE:
        tag = "trunk"
    return f"=== {title} ===\nContributors: someone\nStable tag: {tag}\n\n== Changelog ==\n\n= {heading} =\n* Changes\n"


def search(term):
    theme = "bookstore" if OTHER else "tuaug4"
    shown = term if VULN else html.escape(term)
    return (f'<html><head><link rel="stylesheet" href="{PREFIX}/wp-content/themes/{theme}/style.css" /></head><body>\n'
            f'<input type="text" value="{html.escape(term)}" name="s" />\n'
            f"<h1 class=\"padtwenty\">Term Searched:  '{shown}'</h1>\n</body></html>")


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
        term = parse_qs(url.query).get("s", [""])[0]
        if CATCHALL:
            self._send(200, f"<html><body>/wp-content/themes/tuaug4/ Term Searched:  '{html.escape(term)}'</body></html>")
        elif PRODUCT == "tuaug4":
            if url.path == f"{PREFIX}/" and SEARCH:
                # the real theme on PHP 8 answers 500 once its footer fails
                self._send(500 if VULN else 200, search(term))
            elif url.path == f"{PREFIX}/wp-content/themes/tuaug4/style.css":
                name = "Bookstore" if OTHER else "Tuaug4"
                self._send(200, f"/*\nTheme Name: {name}\nVersion: {'1.4' if VULN else '1.5'}\n*/\n", "text/css")
            else:
                self._send(404, "Not found", "text/plain")
        elif url.path == f"{PREFIX}/wp-content/plugins/{PLUGINS[PRODUCT][0]}/{PLUGINS[PRODUCT][1]}":
            self._send(200, readme(), "text/plain")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
