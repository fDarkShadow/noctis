#!/usr/bin/env python3
"""Xplode CMS module_wrapper.asp SearchString reflected XSS mock.

XPLODE_XSS_MODE:
  vuln     /cms/module_wrapper.asp reflects SearchString unescaped
  patched  SearchString is HTML-escaped
  echo     honeypot: every path answers 200 and reflects the raw + decoded request line
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("XPLODE_XSS_MODE", "patched")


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
        if MODE == "echo":
            return self._send(200, "<html><body><pre>%s\n%s</pre></body></html>" % (self.path, unquote(self.path)))
        if u.path != "/cms/module_wrapper.asp":
            return self._send(404, "Not found")
        q = parse_qs(u.query).get("SearchString", [""])[0]
        if MODE == "vuln":
            return self._send(200, "<html><body>Results for %s</body></html>" % q)
        self._send(200, "<html><body>Results for %s</body></html>" % html.escape(q))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
