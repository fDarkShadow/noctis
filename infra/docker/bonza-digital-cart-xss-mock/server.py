#!/usr/bin/env python3
"""Bonza Digital Cart Script searchresults.php reflected XSS mock.

BONZA_XSS_MODE:
  vuln     /shop/searchresults.php reflects SearchTerm unescaped inside <b>
  patched  SearchTerm is HTML-escaped
  echo     honeypot: any path answers 200 and reflects SearchTerm
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BONZA_XSS_MODE", "patched")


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
        q = parse_qs(u.query).get("SearchTerm", [""])[0]
        if MODE == "echo":
            return self._send(200, "<html><body>Results for <b>%s</b></body></html>" % q)
        if u.path == "/shop/index.php":
            return self._send(200, '<html><body><a href="cart.php">cart</a> <a href="contactus.php">Contact</a></body></html>')
        if u.path == "/shop/searchresults.php":
            shown = q if MODE == "vuln" else html.escape(q)
            return self._send(200, "<html><body>Results for <b>%s</b></body></html>" % shown)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
