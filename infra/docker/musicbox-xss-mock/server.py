#!/usr/bin/env python3
"""Musicbox index.php search term reflected XSS mock (no CVE).

MB_MODE
  vuln      /musicbox/index.php?in=song&term=<x>&action=search prints <x> unescaped
  patched   the term is HTML-escaped
  catchall  every path echoes the whole request path unescaped (the other-script control must keep it clean)
"""
import html
import os
from urllib.parse import urlsplit, parse_qs, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MB_MODE", "patched")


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
        if MODE == "catchall":
            self._send(200, "<html><head><title>Musicbox</title></head><form action=\"%s\"></form></html>" % unquote(self.path))
        elif u.path == "/musicbox/index.php":
            term = parse_qs(u.query).get("term", [""])[0]
            term = term if MODE == "vuln" else html.escape(term)
            self._send(200, "<html><head><title>Musicbox</title></head><body>Search: \"%s\"</body></html>" % term)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
