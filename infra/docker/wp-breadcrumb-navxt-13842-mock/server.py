#!/usr/bin/env python3
"""Breadcrumb NavXT block mock (CVE-2025-13842). MOCK_VARIANT: noblock, inner (block on a page only), cached (query string ignored), pretext (link before the trail), other."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VERSION = "7.5.0" if VULN else "7.5.1"
README = "=== Breadcrumb NavXT ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Update\n" % (VERSION, VERSION)
PRETEXT = '<a href="/">Start</a>:' if VARIANT == "pretext" else ""
ITEM = '<span property="itemListElement" typeof="ListItem"><span class="current-item" property="name">Public</span></span>'


def page(trail):
    return ('<html><body><div class="breadcrumbs wp-block-bcn-breadcrumb-trail" typeof="BreadcrumbList">\n'
            '\t<span>%s</span>\n\t%s</div></body></html>' % (PRETEXT, trail))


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
        query = parse_qs(url.query)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not Found")
        path = url.path[len(PREFIX):]
        route = query.get("rest_route", [""])[0]
        if VARIANT == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if path == "/wp-content/plugins/breadcrumb-navxt/readme.txt":
            return self._send(200, README, "text/plain")
        if route == "/wp/v2/pages":
            link = "http://%s%s/public-page/" % (self.headers.get("Host"), PREFIX)
            return self._send(200, json.dumps([{"link": link}]), "application/json")
        if route:
            return self._send(404, "{}", "application/json")
        block = {"noblock": (), "inner": ("/public-page/",)}.get(VARIANT, ("/", "/public-page/"))
        if path in block:
            empty = VULN and VARIANT != "cached" and "post_id" in query
            return self._send(200, page("" if empty else ITEM))
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
