#!/usr/bin/env python3
"""Echelon i.LON SmartServer web interface detection mock (no CVE).

ILOSD_MODE:
  vuln     /: SmartServer 3 login page with the loginbtn element
  vuln2    /: SmartServer 2 login page
  patched  404 everywhere
  echo     every path returns the login page (control must suppress it)
  partial  / answers 200 with the product name but no loginbtn
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ILOSD_MODE", "patched")
PAGE = ('<html><head><title>Login</title></head><body><h1>i.LON SmartServer 3</h1>'
        '<input type="button" id="loginbtn " value="Login"></body></html>')
PAGE2 = PAGE.replace("SmartServer 3", "SmartServer 2")
PARTIAL = '<html><head><title>Login</title></head><body><h1>i.LON SmartServer 3</h1></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "vuln2":
                return self._send(200, PAGE2)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
