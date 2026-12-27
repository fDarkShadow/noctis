#!/usr/bin/env python3
"""Car Demon compact search form mock (CVE-2024-13334).

/cars/ renders the form. search_condition is echoed into a hidden input with a backslash before quotes
(WordPress slashing); vuln mode leaves it unescaped, patched mode turns it into entities.
CD_PREFIX puts the site under a directory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("CARDEMON_MODE", "patched") == "vuln"
VERSION = os.environ.get("CD_VERSION", "1.8.1" if VULN else "1.8.2")
PREFIX = os.environ.get("CD_PREFIX", "")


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
        if url.path == PREFIX + "/wp-content/plugins/car-demon/readme.txt":
            self._send(200, f"=== Car Demon ===\nStable tag: {VERSION}\n", "text/plain")
        elif url.path == PREFIX + "/":
            self._send(200, f'<html><body><select class="search_condition" name="search_condition"></select><a href="{PREFIX}/cars/">Cars</a></body></html>')
        elif url.path == PREFIX + "/cars/":
            value = parse_qs(url.query).get("search_condition", [""])[0]
            value = value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
            if not VULN:
                value = html.escape(value)
            self._send(200, '<html><body><form method="get">\n'
                       f'<input type="hidden" name="search_condition" value="{value}" />\n</form></body></html>')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
