#!/usr/bin/env python3
"""WordPress + CtyGrid Hyp3rL0cal Search mock (CVE-2025-23695).

HCS_MODE: vuln or patched.
HCS_VERSION: release announced by the plugin readme.txt.
HCS_PRODUCT: name in the readme title (another product must stay clean).
HCS_PREFIX: directory WordPress lives under (e.g. /blog).
HCS_PAGE: "off" when the City Search page does not exist.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HCS_MODE", "patched")
VERSION = os.environ.get("HCS_VERSION", "0.1.1.2" if MODE == "vuln" else "0.1.2")
PREFIX = os.environ.get("HCS_PREFIX", "")
PRODUCT = os.environ.get("HCS_PRODUCT", "CtyGrid Hyp3rL0cal Search Wordpress Plugin")
README = f'=== {PRODUCT} ===\nContributors: noctis\nStable tag: "{VERSION}"\n'
PAGE = os.environ.get("HCS_PAGE", "on") != "off"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == PREFIX + "/wp-content/plugins/hyp3rl0cal-city-search/readme.txt":
            self._send(200, README, "text/plain; charset=utf-8")
        elif path == PREFIX + "/" and PAGE:
            query = parse_qs(urlsplit(self.path).query)
            if query.get("pagename") != ["city-search"]:
                return self._send(200, "<html><body>Home</body></html>")
            where = query.get("where", [""])[0]
            if MODE != "vuln":
                where = html.escape(where, quote=True)
            self._send(200, f'<html><body><strong><a href="#">Places</a> / <a href="#">{where}</a> / </strong></body></html>')
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
