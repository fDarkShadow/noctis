#!/usr/bin/env python3
"""Jasig / Apereo CAS web interface detection mock (no CVE).

CASD_MODE
  vuln     /cas/login answers 200 with several CAS markers
  login    only /login carries the markers
  webapp   only /cas-server-webapp/login carries the markers
  header   Server: Apereo CAS on every answer, login pages 404 (fallback on /)
  partial  /cas/login answers 200 with a single marker
  patched  404 everywhere
  echo     every path answers 200 with a generic page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CASD_MODE", "patched")
PAGE = (
    "<!DOCTYPE html>\n<html>\n<head>\n  <title>CAS - Central Authentication Service</title>\n"
    '  <script src="/cas/js/cas.js"></script>\n</head>\n'
    '<body><form method="post" id="fm1" action="login"></form>\n'
    '<footer>Powered by <a href="https://www.apereo.org">Apereo CAS</a></footer></body></html>'
)
FORM = '<html><body><form method="post" id="fm1" action="login">x</form></body></html>'
GENERIC = "<html><head><title>Welcome</title></head><body>hello</body></html>"
LOGIN = {"vuln": "/cas/login", "login": "/login", "webapp": "/cas-server-webapp/login"}


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Apereo CAS" if MODE == "header" else "Apache"

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, GENERIC)
        if MODE == "header" and path == "/":
            return self._send(200, GENERIC)
        if MODE in LOGIN and path == LOGIN[MODE]:
            return self._send(200, PAGE)
        if MODE == "partial" and path == "/cas/login":
            return self._send(200, FORM)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
