#!/usr/bin/env python3
"""WordPress April's Super Functions Pack readme.php XSS mock (CVE-2014-100026).

APRIL_MODE: vuln (page parameter printed unencoded) | patched (HTML-encoded) | echo (honeypot: every path
prints every query value unencoded)
APRIL_BASE: WordPress base path, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("APRIL_MODE", "patched")
BASE = os.environ.get("APRIL_BASE", "").rstrip("/")
SCRIPT = BASE + "/wp-content/plugins/aprils-super-functions-pack/readme.php"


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
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        page = ""
        for kv in parts.query.split("&"):
            if kv.startswith("page="):
                page = unquote(kv[5:])
        if MODE != "vuln":
            page = html.escape(page)
        self._send(200, "<html><body><h2>April's Super Functions Pack</h2>"
                        "<form><input name=\"page\" value=\"%s\"></form></body></html>" % page)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
