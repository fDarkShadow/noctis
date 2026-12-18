#!/usr/bin/env python3
"""SmarterMail web interface detected mock (no CVE).

GET /Login.aspx (older releases), GET /interface/root (current releases)

SMDETECT_MODE
  vuln     /Login.aspx carries the SmarterMail title
  spa      only /interface/root serves the single-page application (Login.aspx is 404)
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SMDETECT_MODE", "patched")
SPA = '<html ng-app="smartermail"><head><script>var stProductVersion = "100.0.8600";var stSystemHostname = "mail.example.org";</script></head></html>'
PAGE = "<html><head><title>Login</title></head><body><h1>>SmarterMail Enterprise 15.7</h1></body></html>"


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
        if MODE == "spa" and path == "/interface/root":
            return self._send(200, SPA)
        if path == "/Login.aspx":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
