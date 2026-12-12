#!/usr/bin/env python3
"""Siestta login.php idioma XSS mock (CVE-2010-1711).

SIESTTA1711_MODE:
  vuln     <dir>/login.php prints idioma unencoded in the page (language include warning)
  patched  idioma is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with a Siestta mention
SIESTTA1711_DIR: install folder, default /siestta; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SIESTTA1711_MODE", "patched")
DIR = os.environ.get("SIESTTA1711_DIR", "/siestta").rstrip("/")
PAGE = ("<html><body><b>Warning</b>: include(idioma/%s.php): failed to open stream: "
        "No such file or directory in <b>/var/www/siestta/login.php</b> on line 3</body></html>")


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
            self._send(200, "<html><body>Siestta %s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/login.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("idioma", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, PAGE % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
