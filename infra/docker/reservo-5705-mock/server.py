#!/usr/bin/env python3
"""Reservo Image Hosting Script search XSS mock (CVE-2018-5705).

RESERVO_MODE: vuln (t printed unencoded inside the loadBrowsePage calls) | patched (encoded) |
echo (honeypot: every path echoes the raw query string)
RESERVO_BASE: install folder, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("RESERVO_MODE", "patched")
BASE = os.environ.get("RESERVO_BASE", "").rstrip("/")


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
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body><p>%s</p></body></html>" % parts.query)
            return
        if parts.path != BASE + "/search/":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        t = ""
        for kv in parts.query.split("&"):
            if kv.startswith("t="):
                t = unquote(kv[2:])
        if MODE == "vuln":
            val = t.replace('"', "")
        else:
            val = html.escape(t)
        self._send(200, "<html><body><script>\n$(function(){ loadBrowsePageRecentImages('%s');\n"
                        "loadBrowsePageAlbums('%s'); });\n</script></body></html>" % (val, val))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
