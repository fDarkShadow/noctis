#!/usr/bin/env python3
"""Monsta FTP openFolder reflected XSS mock.

MONSTA_MODE:
  vuln     / returns the login page reflecting openFolder unescaped in a form field
  patched  openFolder is HTML-escaped
  echo     honeypot: every path returns the login page reflecting openFolder
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MONSTA_MODE", "patched")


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
        return ('<html><head><title>Monsta FTP</title></head><body><form>'
                '<input type="hidden" name="folder" value="%s"><input type="submit" value="Login"></form></body></html>' % q)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query).get("openFolder", [""])[0]
        if MODE == "echo":
            return self._send(200, self._page(q))
        if u.path != "/":
            return self._send(404, "Not found")
        self._send(200, self._page(q if MODE == "vuln" else html.escape(q)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
