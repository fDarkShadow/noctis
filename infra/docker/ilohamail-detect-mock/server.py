#!/usr/bin/env python3
"""IlohaMail webmail detection mock (no CVE).

GET /webmail/index.php

ILODET_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  dir      page only under /webmail/source/index.php
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ILODET_MODE", "patched")
PAGE = "<html><body><h2>Welcome to IlohaMail</h2><form></form><p>Powered by <a href=\"http://ilohamail.org\">IlohaMail</a></p></body></html>"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "dir" and path == "/webmail/source/index.php":
            return self._send(200, PAGE)
        if path == "/webmail/index.php":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><body><h2>Welcome</h2>no markers</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
