#!/usr/bin/env python3
"""Drobo DroboPix web application mock (no CVE).

GET /DroboPix/             application page
GET /DroboPix/api/drobo.php  JSON device description

DPIX_MODE
  vuln     the page and the API are served
  patched  nothing is served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the DroboPix markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DPIX_MODE", "patched")
PAGE = '<html><head><title>DroboApp</title><script src="webui.drobopix.js"></script></head><body></body></html>'
API = '{"mModel":"Drobo 5N2","mVersion":"4.1.1 [11.9.0-122]","mESAID":"DRB1234567890"}'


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
        if path == "/DroboPix/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        if path == "/DroboPix/api/drobo.php" and MODE == "vuln":
            return self._send(200, API)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
