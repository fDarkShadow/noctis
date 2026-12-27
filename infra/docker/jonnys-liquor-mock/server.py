#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from html import escape
from mocklib import serve

MODE = os.environ.get("JONNY_MODE", "patched")
# browse.php of Jonnys Liquor 1.0: the search value goes into the view links. patched encodes it.
# echo: another site that reflects the value without being the product.
def page(search):
    title = "Search" if MODE == "echo" else "Johnny's Liquor - Whiskey"
    shown = escape(search) if MODE == "patched" else search
    return ('<!DOCTYPE html><html><head><title>%s</title></head><body><form method="get" action="browse.php" id="search-box">'
            '<input name="search" type="text"/></form><div id="view-buttons"><a href="browse.php?search=%s&view=grid">grid</a></div>'
            '</body></html>') % (title, shown)

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path.endswith("/browse.php"):
            self._send(200, page(parse_qs(url.query).get("search", [""])[0]))
        else:
            self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
