#!/usr/bin/env python3
"""Confluence status-list-mo error page reflected XSS mock.

CONFXSS_MODE:
  vuln     an unknown template under /pages/includes/ is reflected unescaped in the error page
  patched  the name is HTML-escaped
  echo     honeypot: every path is reflected unescaped
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("CONFXSS_MODE", "patched")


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
    def _page(name):
        return "<html><body><h1>Error</h1><p>Unable to find template %s</p></body></html>" % name

    def do_GET(self):
        p = unquote(self.path.split("?")[0])
        if MODE == "echo":
            return self._send(404, self._page(p))
        if p.startswith("/pages/includes/status-list-mo"):
            return self._send(404, self._page(p if MODE == "vuln" else html.escape(p)))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
