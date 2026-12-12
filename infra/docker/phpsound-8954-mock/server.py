#!/usr/bin/env python3
"""phpSound index.php explore filter XSS mock (CVE-2014-8954).

PHPSOUND_MODE: vuln (filter printed unencoded) | patched (HTML-encoded) | echo (honeypot: every path
prints every query value unencoded)
PHPSOUND_BASE: phpSound base path, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPSOUND_MODE", "patched")
BASE = os.environ.get("PHPSOUND_BASE", "").rstrip("/")
INDEX = BASE + "/index.php"
HOME = "<html><head><title>phpSound</title></head><body><h1>phpSound<</h1><p>Explore new music</p></body></html>"
PAGE = "<html><head><title>phpSound %s</title></head><body><h2>>Search Results<</h2><p>%s</p></body></html>"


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
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            v = " ".join(params.values())
            self._send(200, HOME + PAGE % (v, v))
            return
        if parts.path != INDEX:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if params.get("a") != "explore":
            self._send(200, HOME)
            return
        val = params.get("filter", "")
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, HOME + PAGE % (val, val))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
