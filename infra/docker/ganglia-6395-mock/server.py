#!/usr/bin/env python3
"""Ganglia Web host_regex XSS mock (CVE-2013-6395).

GANGLIA6395_MODE:
  vuln     <dir>/?r=custom prints host_regex unencoded in a form field value
  patched  host_regex is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with a Ganglia mention
GANGLIA6395_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GANGLIA6395_MODE", "patched")
DIR = os.environ.get("GANGLIA6395_DIR", "").rstrip("/")
HOME = ("<html><head><title>Ganglia:: Custom view</title></head><body>"
        "<form><input name='host_regex' value='%s'></form></body></html>")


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
            self._send(200, "<html><body>Ganglia %s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        page = params.get("host_regex", "")
        if MODE != "vuln":
            page = html.escape(page)
        self._send(200, HOME % page)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
