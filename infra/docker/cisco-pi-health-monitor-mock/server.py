#!/usr/bin/env python3
"""Cisco Prime Infrastructure Health Monitor login page mock (no CVE).

GET /login.jsp

CPH_MODE
  vuln     the login page names Cisco Prime Infrastructure and the Health Monitor
  patched  another page
  echo     every path returns the login page (control must suppress it)
  partial  product name without the Health Monitor text (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CPH_MODE", "patched")
PAGE = ("<html><head><title>Cisco Prime Infrastructure</title></head><body><h1>Health Monitor Login Page</h1>"
        "<div class=\"productVersion\">\n   Version: 3.1.0</div></body></html>")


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
        if path == "/login.jsp":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><body>Cisco Prime Infrastructure</body></html>")
            return self._send(200, "<html><body>Router</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
