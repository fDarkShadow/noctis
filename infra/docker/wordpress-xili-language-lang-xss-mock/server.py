#!/usr/bin/env python3
"""WordPress Xili Language plugin lang parameter reflected XSS mock.

XILI_MODE:
  vuln     / reflects the lang parameter in the html lang attribute, quote only backslash-escaped
  patched  the value is HTML-escaped
  echo     honeypot: every query parameter is reflected in the lang attribute
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XILI_MODE", "patched")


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
    def _page(v):
        return '<!DOCTYPE html><html lang="%s"><head><title>Blog</title></head><body>hello</body></html>' % v

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if MODE == "echo":
            v = next(iter(q.values()), ["en"])[0]
            return self._send(200, self._page(v.replace('"', '\\"')))
        if u.path != "/":
            return self._send(404, "Not found")
        v = q.get("lang", ["en"])[0]
        if MODE == "vuln":
            v = v.replace('"', '\\"')
        else:
            v = html.escape(v)
        self._send(200, self._page(v))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
