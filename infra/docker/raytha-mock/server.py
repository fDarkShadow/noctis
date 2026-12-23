#!/usr/bin/env python3
"""Raytha public list page mock. RAYTHA_MODE: vuln (?filter= evaluated as SQL) | patched (text) |
random (page length varies on every request)."""
import os
import random
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("RAYTHA_MODE", "patched")
ITEMS = "".join('<article><a href="/post-%d">Post %d</a><p>%s</p></article>' % (i, i, "lorem " * 30)
                for i in range(4))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        if u.path not in ("/posts", "/"):
            self.send_error(404)
            return
        flt = parse_qs(u.query).get("filter", [""])[0]
        items = ITEMS if not flt else "<h3>No items found</h3>"
        if MODE == "vuln":
            m = re.search(r"AND (\d+)\*(\d+)=(\d+) AND ", flt)
            if m and int(m.group(1)) * int(m.group(2)) == int(m.group(3)):
                items = ITEMS
        if MODE == "random":
            items = "x" * random.randint(0, 200000)
        body = ("<!DOCTYPE html><html><body>%s<footer>Powered by raytha</footer></body></html>" % items).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
