#!/usr/bin/env python3
"""AKIPS Network Monitor home page mock (no CVE).

GET /

AKD_MODE
  vuln     the home page with the AKIPS Network Monitor title
  patched  nothing served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page with another title (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("AKD_MODE", "patched")
PAGE = (
    "<html><head><title>AKIPS Network Monitor</title></head><body>"
    '<a href="http://www.akips.com">AKIPS</a> Version: 17.3 </body></html>'
)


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
        if path == "/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head><body>www.akips.com</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
