#!/usr/bin/env python3
"""Ganesha Digital Library search keyword reflected XSS mock.

GDL_MODE:
  vuln     /gdl/gdl.php reflects keyword unescaped
  patched  keyword is HTML-escaped
  echo     honeypot: every path returns a page reflecting keyword
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GDL_MODE", "patched")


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

    @staticmethod
    def _page(q):
        return ('<html><body><form><input name="keyword" value="%s"></form>'
                '<p>Powered By GDL</p></body></html>' % q)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query).get("keyword", [""])[0]
        if MODE == "echo":
            return self._send(200, self._page(q))
        if u.path != "/gdl/gdl.php":
            return self._send(404, "Not found")
        self._send(200, self._page(q if MODE == "vuln" else html.escape(q)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
