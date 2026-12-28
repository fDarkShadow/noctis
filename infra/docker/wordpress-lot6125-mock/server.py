#!/usr/bin/env python3
# Mock of the WordPress plugins of CVE-2025-25165 (Company Directory), -25169 (Authors Autocomplete Meta Box),
# -25170 (Migrate Posts), -25173 (FastBook) and -26536 (Another Events Calendar). MOCK_PRODUCT picks one. Titles,
# Stable tags and changelogs are those of the official packages; none has a fixed release, so the patched readmes
# are invented next releases. The calendar page is shaped on the plugin's monthly view on a real WordPress.
# MOCK_MODE: vuln, patched, other (another product's readme), nocalendar (readme only, AEC) or reflector (every
# request is echoed raw, no plugin).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "aec")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
PERMALINKS = os.environ.get("MOCK_PERMALINKS", "pretty")


def readme(title, tag, changelog):
    return f"=== {title} ===\nStable tag: {tag}\n\n== Changelog ==\n\n{changelog}\n"


def log(*versions):
    return "".join(f"= {v} =\n* Changes\n\n" for v in versions)


MP_TAGS = "migrate posts, copy post, post duplicator"
MP_FIRST = "This is first release. \n\n== Upgrade Notice ==\nThis is first release. "
FB = "FastBook - Responsive Appointment Booking and Scheduling System"
# key: (slug, readme file name, vuln readme, patched readme)
PRODUCTS = {
    "cd": ("staff-directory-pro", "readme.txt",
           readme("Staff Directory Plugin: Company Directory", "4.3", log("4.3", "4.2")),
           readme("Staff Directory Plugin: Company Directory", "4.4", log("4.4", "4.3"))),
    "aa": ("authors-autocomplete-meta-box", "readme.txt",
           readme("Authors Autocomplete Meta Box", "1.2", log("1.2", "1.1", "1.0")),
           readme("Authors Autocomplete Meta Box", "1.3", log("1.3", "1.2"))),
    "mp": ("migrate-post", "readme.txt",
           readme("Migrate Posts", MP_TAGS, MP_FIRST),
           readme("Migrate Posts", MP_TAGS, log("1.1") + MP_FIRST)),
    "fb": ("fastbook-responsive-appointment-booking-and-scheduling-system", "readme.txt",
           readme(FB, "4.3", log("1.0", "1.1")),
           readme(FB, "4.3", log("1.0", "1.1", "1.2"))),
    "aec": ("another-events-calendar", "README.txt",
            readme("Another Events Calendar", "1.7.0", log("1.7.0", "1.6.0")),
            readme("Another Events Calendar", "1.7.1", log("1.7.1", "1.7.0"))),
}
SLUG, FILE, VULN, FIXED = PRODUCTS[PRODUCT]
README = f"{PREFIX}/wp-content/plugins/{SLUG}/{FILE}"


def calendar(raw_query):
    """Monthly view: the previous / next links repeat the query with its parameter names decoded."""
    pairs = parse_qsl(raw_query, keep_blank_values=True)
    link = f"{PREFIX}/aec-calendar/?" + "".join(f"{k}={v}&#038;" for k, v in pairs) + "mo=1&#038;yr=2027"
    if MODE == "patched":
        link = html.escape(link)
    return ('<html><body><div class="aec aec-monthly-calendar"><div class="btn-group">'
            f'<a href="{link}" class="btn btn-default btn-sm"> <span></span></a></div></div></body></html>')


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
        if MODE == "reflector":
            return self._send(200, f"<html><body>{unquote(self.path)}</body></html>")
        if MODE != "other" and url.path == README:
            return self._send(200, VULN if MODE in ("vuln", "nocalendar") else FIXED, "text/plain; charset=utf-8")
        if MODE == "other" and url.path == README:
            return self._send(200, readme("Some Other Product", "0.1", log("0.1")), "text/plain")
        if PRODUCT == "aec" and MODE in ("vuln", "patched"):
            if PERMALINKS == "pretty" and url.path == f"{PREFIX}/aec-calendar/":
                return self._send(200, calendar(url.query))
            if PERMALINKS == "plain" and url.path == f"{PREFIX}/" and url.query.startswith("pagename=aec-calendar&"):
                return self._send(200, calendar(url.query))
        if url.path == f"{PREFIX}/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
