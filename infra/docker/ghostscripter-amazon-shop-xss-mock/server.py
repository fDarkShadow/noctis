#!/usr/bin/env python3
"""GhostScripter Amazon Shop search.php reflected XSS mock.

AMAZONSHOP_XSS_MODE:
  vuln     /amazon/search.php reflects query unescaped
  patched  query is HTML-escaped
  echo     honeypot: search.php answers a fixed page (no reflection)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AMAZONSHOP_XSS_MODE", "patched")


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
        if u.path != "/amazon/search.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query).get("query", [""])[0]
        if MODE == "echo":
            return self._send(200, "<html><body>Search results</body></html>")
        if MODE == "vuln":
            return self._send(200, "<html><body>Results for %s</body></html>" % q)
        self._send(200, "<html><body>Results for %s</body></html>" % html.escape(q))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
