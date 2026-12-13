#!/usr/bin/env python3
"""Megapolis.Portal Manager publication category dateFrom reflected XSS mock (CVE-2014-8381).

MEGAPOLIS_MODE:
  vuln     <dir>/control/uk/publish/category prints dateFrom raw in the filter form
  patched  dateFrom is HTML-encoded
  echo     honeypot without the filter form: every path prints its query string
MEGAPOLIS_DIR: install folder, default "/portal"; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MEGAPOLIS_MODE", "patched")
DIR = os.environ.get("MEGAPOLIS_DIR", "/portal")
PAGE = DIR + "/control/uk/publish/category"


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
        date_from = parse_qs(parts.query).get("dateFrom", [""])[0]
        if MODE != "vuln":
            date_from = html.escape(date_from)
        self._send(200, '<html><body><form action="%s" method="get">'
                        '<input name="dateFrom" value="%s"><input name="dateTo" value="">'
                        "</form></body></html>" % (PAGE, date_from))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
