#!/usr/bin/env python3
"""PHPB2B offer/list.php mock. PB2B_MODE: vuln (q reflected raw) | patched (q HTML-escaped).
PB2B_ECHO=1: honeypot echoing the whole query string on every path. PB2B_OTHER=1: no PHPB2B text.
PB2B_DIR: install folder (default /phpb2b)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

VULN = os.environ.get("PB2B_MODE", "patched") == "vuln"
ECHO = os.environ.get("PB2B_ECHO", "") == "1"
OTHER = os.environ.get("PB2B_OTHER", "") == "1"
DIR = os.environ.get("PB2B_DIR", "/phpb2b")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        raw = unquote(parts.query)
        if ECHO:
            return self._send(200, "<html><body>PHPB2B e-commerce Web Site Management System >Powered by PHPB2B %s</body></html>" % raw)
        if parts.path == DIR + "/index.php":
            if OTHER:
                return self._send(200, "<html><title>Shop</title></html>")
            return self._send(200, "<html><title>PHPB2B e-commerce Web Site Management System</title><body>Home <a>>Powered by PHPB2B</a></body></html>")
        if parts.path == DIR + "/offer/list.php":
            q = parse_qs(parts.query).get("q", [""])[0]
            shown = q if VULN else html.escape(q)
            return self._send(200, "<html><body><h1>Search</h1><p>Results for: %s</p></body></html>" % shown)
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
