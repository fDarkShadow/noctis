#!/usr/bin/env python3
"""F5 BIG-IQ web interface detected mock (no CVE).

GET /ui/login/

BIGIQD_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  tplver   login page without ?ver=, version only in /ui/js/templates.js
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BIGIQD_MODE", "patched")
PAGE = "<html><head><title>BIG-IQ Centralized Management</title><link rel=\"stylesheet\" href=\"/ui/css/main.css?ver=8.2.0.1.37\"></head><body>F5 Networks, Inc.</body></html>"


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
        if MODE == "tplver":
            if path == "/ui/login/":
                return self._send(200, PAGE.replace("?ver=8.2.0.1.37", ""))
            if path == "/ui/js/templates.js":
                return self._send(200, "var t='Management&version=8.2.0.1.37';")
        if path == "/ui/login/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
