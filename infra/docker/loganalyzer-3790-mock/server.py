#!/usr/bin/env python3
"""Adiscon LogAnalyzer index.php highlight XSS mock (CVE-2012-3790).

LOGAN_MODE:
  vuln     index.php prints the highlight parameter unencoded
  patched  highlight is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no LogAnalyzer text)
LOGAN_DIR: install dir, default "/loganalyzer" ("" = web root); other paths answer 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("LOGAN_MODE", "patched")
DIR = os.environ.get("LOGAN_DIR", "/loganalyzer")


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
        if parts.path != DIR + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        hl = params.get("highlight", "")
        if MODE != "vuln":
            hl = html.escape(hl)
        self._send(200, "<html><head><title>Adiscon LogAnalyzer</title></head><body>"
                        '<input name="highlight" value="%s"></body></html>' % hl)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
