#!/usr/bin/env python3
"""Shopzilla Comparison Shopping Script search.php mock (no CVE).

GET <dir>/search.php?s=<term>   term echoed into the results page

SZS_MODE:
  vuln     s is printed unencoded
  patched  s is HTML-escaped
  echo     honeypot: every path prints every query value unencoded (no product name)
SZS_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SZS_MODE", "patched")
DIR = os.environ.get("SZS_DIR", "")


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
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        if u.path != DIR + "/search.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        term = params.get("s", "")
        if MODE != "vuln":
            term = html.escape(term)
        self._send(200, "<html><head><title>Search</title></head><body><h1>Comparison Shopping Script</h1>"
                        "<p>Results for: %s</p></body></html>" % term)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
