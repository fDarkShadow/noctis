#!/usr/bin/env python3
"""WordPress Recommend to a friend raf_form.php current_url reflected XSS mock (CVE-2013-7276).

WPRAF_MODE:
  vuln     <dir>/wp-content/plugins/recommend-a-friend/inc/raf_form.php prints current_url raw
  patched  current_url is HTML-encoded
  echo     honeypot without the plugin heading: every path prints its query string
WPRAF_DIR: blog folder, default "/wordpress"; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WPRAF_MODE", "patched")
DIR = os.environ.get("WPRAF_DIR", "/wordpress")
PAGE = DIR + "/wp-content/plugins/recommend-a-friend/inc/raf_form.php"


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
        url = parse_qs(parts.query).get("current_url", [""])[0]
        if MODE != "vuln":
            url = html.escape(url)
        self._send(200, '<html><body><h3>Recommend this page</h3><form method="post">'
                        '<input type="hidden" name="url" value="%s"></form></body></html>' % url)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
