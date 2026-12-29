#!/usr/bin/env python3
"""Bagisto search page reflected XSS mock (CVE-2025-40675).

BAGISTO_MODE
  vuln      /search writes query raw into the meta tags and the heading of a storefront page
  patched   query is HTML-escaped
  other     query is written raw by a page that is not a Bagisto storefront
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("BAGISTO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/search":
            return self._send(404, "Not found")
        query = parse_qs(u.query).get("query", [""])[0]
        if MODE == "patched":
            query = html.escape(query)
        asset = "/static/app.css" if MODE == "other" else "/themes/shop/default/build/assets/app.css"
        self._send(200, '<html><head><link href="' + asset + '"><meta name="description" content="Search results for : '
                   + query + '"/></head><body><div id="app"><h2 class="text-[26px]">\n  Search results for : ' + query + '  </h2></div></body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
