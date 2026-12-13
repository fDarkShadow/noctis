#!/usr/bin/env python3
"""phpVideoPro medialist.php path-info reflected XSS mock under /phpvideopro.

PVP_MODE:
  vuln     /phpvideopro/medialist.php reflects the path info unescaped
  patched  path info is HTML-escaped
  echo     honeypot: every path returns a phpVideoPro-looking page reflecting its path
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PVP_MODE", "patched")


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
        return '<html><head><Title>phpVideoPro</Title></head><body><form action="/phpvideopro/medialist.php%s"><p>Media list</p></form></body></html>' % q

    def do_GET(self):
        p = unquote(urlsplit(self.path).path)
        if MODE == "echo":
            return self._send(200, self._page(p))
        base = "/phpvideopro/medialist.php"
        if not p.startswith(base):
            return self._send(404, "Not found")
        rest = p[len(base):]
        self._send(200, self._page(rest if MODE == "vuln" else html.escape(rest)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
