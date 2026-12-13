#!/usr/bin/env python3
"""Qianbo mock — /qianbo/en/index.asp page and /qianbo/en/Search.Asp?Range=Product&Keyword=<value>.

QBO_MODE:
  vuln     Keyword is printed raw into the page
  patched  Keyword is HTML-escaped (quotes become &quot;)
  always   every request returns a page mirroring the raw request line (echo/honeypot, must stay clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("QBO_MODE", "patched")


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
        if MODE == "always":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        u = urlsplit(self.path)
        if u.path == "/qianbo/en/index.asp":
            return self._send(200, "<html><body>QianboEmail QianboSubscribe</body></html>")
        if u.path == "/qianbo/en/Search.Asp":
            f = unquote(u.query.split("Keyword=", 1)[1]) if "Keyword=" in u.query else ""
            if MODE != "vuln":
                f = html.escape(f)
            return self._send(200, "<html><body><p>Search Products: %s</p></body></html>" % f)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
