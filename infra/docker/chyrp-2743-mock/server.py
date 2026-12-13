#!/usr/bin/env python3
"""Chyrp admin/help.php title parameter XSS mock (CVE-2011-2743).

CHYRP_XSS_MODE:
  vuln     <dir>/admin/help.php prints the title parameter unencoded
  patched  title is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (the witness must suppress it)
CHYRP_DIR: blog folder, default "/blog"; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CHYRP_XSS_MODE", "patched")
DIR = os.environ.get("CHYRP_DIR", "/blog")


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
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/admin/help.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        title = params.get("title", "")
        if MODE != "vuln":
            title = html.escape(title)
        self._send(200, '<html><body><a title="Help: %s">Help</a></body></html>' % title)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
