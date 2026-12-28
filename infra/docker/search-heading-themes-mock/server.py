#!/usr/bin/env python3
"""WordPress search page of the Polka Dots, moseter and Offset Writing themes
(CVE-2025-22789, CVE-2025-22790, CVE-2025-22791).

SEARCH_THEME    polka-dots | moseter | offset-writing
SEARCH_PREFIX   optional WordPress subdirectory
SEARCH_ASSETS   theme slug the page assets point to (default SEARCH_THEME), to play another active theme
SEARCH_MODE     vuln prints the search term raw, patched escapes it
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SEARCH_MODE", "patched") == "vuln"
THEME = os.environ.get("SEARCH_THEME", "polka-dots")
ASSETS = os.environ.get("SEARCH_ASSETS", THEME)
PREFIX = os.environ.get("SEARCH_PREFIX", "")

HEADINGS = {
    "polka-dots": '<h2>Search Results for "{}"</h2>',
    "moseter": "<h3>Nothing found </h3>\n<p>You searched for: '{}'</p>",
    "offset-writing": '<h2>No matches found!</h2>    <p>      Your search for "{}" gave no matches.</p>',
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != PREFIX + "/":
            return self._send(404, "Not found")
        term = parse_qs(url.query).get("s", [""])[0]
        heading = HEADINGS[THEME].format(term if VULN else html.escape(term)) if term else ""
        self._send(200, f'<html><head><link rel="stylesheet" href="/wp-content/themes/{ASSETS}/style.css">'
                        f"</head><body>{heading}</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
