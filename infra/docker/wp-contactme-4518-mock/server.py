#!/usr/bin/env python3
"""WordPress Contact Form (contactme) xd_resize.php width reflected XSS mock (CVE-2014-4518).

WPCONTACTME_MODE:
  vuln     <dir>/wp-content/plugins/contactme/xd_resize.php prints width raw inside an inline script
  patched  width is HTML-encoded and quoted
  echo     honeypot without the plugin title: every path prints its query string
WPCONTACTME_DIR: blog folder, default "/wordpress"; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WPCONTACTME_MODE", "patched")
DIR = os.environ.get("WPCONTACTME_DIR", "/wordpress")
PAGE = DIR + "/wp-content/plugins/contactme/xd_resize.php"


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
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
            return
        if parts.path != PAGE:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = parse_qs(parts.query)
        width = q.get("width", ["0"])[0]
        if MODE != "vuln":
            width = html.escape(width)
        self._send(200, "<html><head><title>ContactMe</title></head><body><h3>>ContactMe<</h3>"
                        "<script>parent.resizeFrame({width:'%s'})</script></body></html>" % width)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
