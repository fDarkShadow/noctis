#!/usr/bin/env python3
"""Mock of a WordPress site using the Restaurante theme (CVE-2025-52746). Modes: vuln (3.0.7, raw search term), patched (3.1.1, escaped),
subdir (under /blog), other (another theme that echoes the term raw), versiononly (search page not served),
oldheader (3.0.6 as published by the former author: no Text Domain, search page not served)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
import html

from mocklib import serve

MODE = os.environ.get("R52746_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "3.1.1" if MODE == "patched" else "3.0.6" if MODE == "oldheader" else "3.0.7"
THEME = "othertheme" if MODE == "other" else "restaurante"
NAME = "Other Theme" if MODE == "other" else "Restaurante"
AUTHOR = "Someone" if MODE == "other" else "AyeCode Ltd"
SHEET = ("/*\r\nTheme Name: " + NAME + "\r\nAuthor: " + AUTHOR + "\r\nVersion: " + VERSION
         + "\r\nText Domain: " + THEME + "\r\n*/\r\n")
if MODE == "oldheader":
    SHEET = ("/*\r\nTheme Name: Restaurante\r\nTheme URI: http://ketchupthemes.com/restaurante-theme/\r\n"
             "Author: Alexandros Itsios\r\nVersion: " + VERSION + "\r\n*/\r\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        term = parse_qs(url.query).get("s", [None])[0]
        if url.path == PREFIX + "/wp-content/themes/" + THEME + "/style.css":
            self._send(200, SHEET, "text/css")
        elif url.path == PREFIX + "/" and term is not None and MODE not in ("versiononly", "oldheader"):
            shown = html.escape(term) if MODE == "patched" else term
            page = ('<html><head><link href="/wp-content/themes/' + THEME + '/style.css"></head><body>\r\n'
                    '<h1 class="kt-post-entry-title kt-search-title">\r\n'
                    '    Search results for the term: ' + shown + '\r\n</h1></body></html>')
            self._send(200, page, "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
