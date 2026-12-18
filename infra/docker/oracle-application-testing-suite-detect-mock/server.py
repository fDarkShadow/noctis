#!/usr/bin/env python3
"""Oracle Application Testing Suite detection mock (no CVE).

OATS_MODE
  vuln     /olt/Login.do serves the service home page (Version 13.3.0.1 build 178)
  otm      /otm/logon.do serves the page, /olt/Login.do is 404 (second NASL path)
  patched  404 everywhere
  echo     every path returns the page (control must suppress it)
  partial  /olt/Login.do 200 without the marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("OATS_MODE", "patched")
PAGE = ("<html><body><h1>Oracle Application Testing Suite Service Home Page</h1>"
        "<a href=\"/olt/\">Login</a> Version:&nbsp;13.3.0.1 build 178</body></html>")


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
        if MODE == "vuln" and path == "/olt/Login.do":
            return self._send(200, PAGE)
        if MODE == "otm" and path == "/otm/logon.do":
            return self._send(200, PAGE)
        if MODE == "partial" and path == "/olt/Login.do":
            return self._send(200, "<html><body>Login</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
