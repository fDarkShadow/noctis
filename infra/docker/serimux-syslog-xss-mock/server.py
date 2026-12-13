#!/usr/bin/env python3
"""Serimux SSH Console Switch nti/syslog.asp PAGE reflected XSS mock.

SERIX_MODE:
  vuln     /nti/syslog.asp writes the PAGE parameter into the page unescaped
  patched  the PAGE value is HTML-escaped
  echo     honeypot: every .asp path returns a Serimux-looking page reflecting its PAGE
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SERIX_MODE", "patched")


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
    def _page(page):
        return ('<html><head><title>Serimux</title></head><body><h1>Administrative Settings</h1>'
                '<table><tr><td>Syslog Location</td></tr></table>'
                '<a href="syslog.asp?PAGE=%s">refresh</a></body></html>' % page)

    def do_GET(self):
        u = urlsplit(self.path)
        page = dict(parse_qsl(u.query, keep_blank_values=True)).get("PAGE", "")
        if MODE == "echo" and u.path.endswith(".asp"):
            return self._send(200, self._page(page))
        if u.path != "/nti/syslog.asp":
            return self._send(404, "Not found")
        self._send(200, self._page(page if MODE == "vuln" else html.escape(page, quote=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
