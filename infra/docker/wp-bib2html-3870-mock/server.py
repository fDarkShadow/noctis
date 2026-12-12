#!/usr/bin/env python3
"""WordPress bib2html OSBiB create page XSS mock (CVE-2014-3870).

WPBIB3870_MODE:
  vuln     the create page prints styleShortName unencoded in a form attribute
  patched  styleShortName is HTML-encoded
  echo     honeypot: prints every query value unencoded and carries the page title
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WPBIB3870_MODE", "patched")
PAGE = "/wp-content/plugins/bib2html/OSBiB/create/index.php"
TITLE = "<html><head><title>OSBib-Create</title></head><body><h1>OSBib-Create</h1><a>OSBib-Create</a>"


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
        if parts.path != PAGE:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, TITLE + " ".join(params.values()) + "</body></html>")
            return
        val = params.get("styleShortName", "")
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, TITLE + '<form><input type="text" name="styleShortName" value="%s"/></form></body></html>' % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
