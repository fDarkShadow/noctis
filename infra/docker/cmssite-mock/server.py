#!/usr/bin/env python3
"""CMSsite ("Victor's CMS") mock: post.php?post= and category.php?cat_id= SQL injection.

vuln: a UNION SELECT of ten columns reaches the query and its computed title is printed.
patched: the parameter is cast to an integer.
other: a different blog, injectable the same way, without the CMSsite markers.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CMSSITE_MODE", "patched")
BRAND = "Some Blog" if MODE == "other" else "Victor's CMS"
TITLE = "Some Blog" if MODE == "other" else "Victor CMS"
UNION = re.compile(
    r"^-1 UNION SELECT 1,1,CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+)\),4,5,6,7,8,9,10$")


def page(body):
    return ('<!DOCTYPE html><html><head><title>%s</title></head><body>'
            '<a class="navbar-brand" href="index.php">%s</a>%s</body></html>') % (TITLE, BRAND, body)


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
        params = {"/post.php": "post", "/category.php": "cat_id"}
        if url.path in ("/", "/index.php"):
            self._send(200, page("<h2>First Post</h2>"))
        elif url.path in params:
            value = parse_qs(url.query).get(params[url.path], [""])[0]
            m = UNION.match(value)
            title = "First Post"
            if m and MODE in ("vuln", "other"):
                title = bytes.fromhex(m.group(1)).decode() + str(int(m.group(2)) * int(m.group(3)))
            elif m:
                self._send(200, page("<h1>No Post in this Category</h1>"))
                return
            self._send(200, page('<h2><a href="post.php?post=1">%s</a></h2>' % title))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
