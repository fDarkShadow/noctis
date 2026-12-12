#!/usr/bin/env python3
"""Joomla! Currency Converter module convert.php from XSS mock (CVE-2012-1018).

JOOMLA1018_MODE:
  vuln     <dir>/modules/mod_currencyconverter/includes/convert.php prints "from" unencoded
  patched  "from" is HTML-encoded
  echo     honeypot: every path prints every query value unencoded
JOOMLA1018_DIR: Joomla! folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("JOOMLA1018_MODE", "patched")
DIR = os.environ.get("JOOMLA1018_DIR", "").rstrip("/")
SCRIPT = DIR + "/modules/mod_currencyconverter/includes/convert.php"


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
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("from", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, "<html><body><div class='cc'>Converting from %s</div></body></html>" % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
