#!/usr/bin/env python3
"""CultBooking web interface exposed mock (no CVE).

GET /login

CBK_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  placeholder  the front-end placeholder text only
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CBK_MODE", "patched")
PAGE = "<html><head><title>CultBooking</title></head><body><noscript>We're sorry but cultbooking-frontend doesn't work properly without JavaScript enabled.</noscript></body></html>"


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
        if path == "/login":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "placeholder":
                return self._send(200, "<html><body>We're sorry but cultbooking-frontend doesn't work properly without JavaScript enabled.</body></html>")
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
