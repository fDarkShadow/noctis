#!/usr/bin/env python3
"""Serendipity search term XSS mock (CVE-2004-2525).

SP2525_MODE:
  vuln     <dir>/index.php?serendipity[action]=search prints serendipity[searchTerm] unencoded
  patched  the search term is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no Serendipity text)
SP2525_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SP2525_MODE", "patched")
DIR = os.environ.get("SP2525_DIR", "")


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
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path == DIR + "/index.php":
            scope = params.get("serendipity[searchTerm]", "")
            if MODE != "vuln":
                scope = html.escape(scope, quote=True)
            self._send(200, "<html><head><title>Serendipity Blog</title></head><body>"
                            "<p>Search results for: %s</p></body></html>" % scope)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
