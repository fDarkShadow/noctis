#!/usr/bin/env python3
"""Interchange administration login page mock (no CVE).

GET /shop/admin/login.html, /cgi-bin/admin/login.html, /admin/login.html

INTERCHANGE_MODE
  vuln     /shop/admin/login.html answers with the login page
  vuln_root only /admin/login.html answers (later directory of the check)
  patched  the pages are not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the Interchange title (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("INTERCHANGE_MODE", "patched")
PAGE = ("<html><head><title>Interchange: Log in to Administration</title></head><body>Log in<br>"
        "5.10.0 &copy; 2002-2013 Interchange Development Group</body></html>")
DIRS = ("/shop", "/cgi-bin", "")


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
        if MODE == "vuln" and path == "/shop/admin/login.html":
            return self._send(200, PAGE)
        if MODE == "vuln_root" and path == "/admin/login.html":
            return self._send(200, PAGE)
        if MODE == "partial" and path in [d + "/admin/login.html" for d in DIRS]:
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
