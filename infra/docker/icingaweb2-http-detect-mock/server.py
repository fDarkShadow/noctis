#!/usr/bin/env python3
"""Icinga Web 2 login page detected mock (no CVE).

GET /authentication/login, /icinga/authentication/login, /icingaweb2/authentication/login

ICWDET_MODE
  vuln     ['/icingaweb2/authentication/login'] carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ICWDET_MODE", "patched")
PAGE = "<html><head><title>Icinga Web 2 Login</title></head><body><script>var icinga = new Icinga({baseUrl: '/icingaweb2'});</script><footer>Icinga Web 2 &copy; 2013-2022</footer></body></html>"
SERVED = ["/icingaweb2/authentication/login"]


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
        if path in SERVED:
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
