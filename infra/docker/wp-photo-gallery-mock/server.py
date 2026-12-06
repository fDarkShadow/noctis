#!/usr/bin/env python3
"""WordPress Photo Gallery GalleryBox mock — CVE-2015-1055.

Emulates wp-admin/admin-ajax.php?action=GalleryBox (logged-out) of the Photo
Gallery plugin: the image query ends in "ORDER BY `order` <order_by>". Only the
shapes a scanner sends are emulated: asc/desc, and
    asc,(SELECT 0 FROM (SELECT SLEEP(n))x)
which sleeps n seconds once (any number of image rows) and orders unchanged.

PG_MODE:
  vuln     <= 1.2.7: order_by reaches the SQL
  patched  order_by whitelisted to asc/desc: no delay
  tarpit   not vulnerable, a WAF holds every request containing "SLEEP" 9 s
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("PG_MODE", "patched")
PLUGIN = "/wp-content/plugins/photo-gallery/photo-gallery.php"
AJAX = "/wp-admin/admin-ajax.php"
SLEEP_RE = re.compile(
    r"^\s*asc\s*,\s*\(\s*SELECT\s+0\s+FROM\s+\(\s*SELECT\s+SLEEP\((\d+)\)\s*\)\s*\w+\s*\)\s*$", re.I)
POPUP = "<div class=\"bwg_popup\"><img src=\"image1.jpg\"></div>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == PLUGIN:
            return self._send(200, "")
        if url.path == AJAX:
            qs = parse_qs(url.query, keep_blank_values=True)
            if qs.get("action", [""])[0] != "GalleryBox":
                return self._send(200, "0")
            if MODE == "tarpit":
                if "sleep" in url.query.lower():
                    time.sleep(9)
                return self._send(200, POPUP)
            ob = qs.get("order_by", ["asc"])[0]
            if MODE == "vuln":
                m = SLEEP_RE.match(ob)
                if m:
                    time.sleep(int(m.group(1)))
            return self._send(200, POPUP)
        if url.path in ("/", "/wordpress/"):
            return self._send(200, "<html><head><meta name=\"generator\" content=\"WordPress 4.1\" /></head><body>Blog</body></html>")
        return self._send(404, "<html><head><title>Page not found</title></head><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
