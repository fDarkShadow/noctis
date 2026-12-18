#!/usr/bin/env python3
"""IBM Security Identity Manager web interface detection mock (no CVE).

GET /itim/self/jsp/logon/login.jsp, GET /login

ISIM_MODE
  vuln     /itim/self/jsp/logon/login.jsp serves the login page (version in the page)
  vuln_b   only /login serves the page (alternate logo marker, cacheBust version)
  patched  neither page is served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 pages without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ISIM_MODE", "patched")
PAGE = '<html><head><title>IBM Security Identity Manager</title></head><body>IBM Security Identity Manager v7.0.2</body></html>'
PAGE_B = '<html><body><img alt="IBM Security Identity Manager" src="logo.png"><script>var x = {cacheBust: "7.0.2.1"};</script></body></html>'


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
        if MODE == "partial" and path in ("/itim/self/jsp/logon/login.jsp", "/login"):
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        if MODE == "vuln" and path == "/itim/self/jsp/logon/login.jsp":
            return self._send(200, PAGE)
        if MODE == "vuln_b" and path == "/login":
            return self._send(200, PAGE_B)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
