#!/usr/bin/env python3
"""Cisco Content Security Management web interface detection mock (no CVE).

CSMD_MODE:
  vuln     /login: IronPort-titled login page with a version
  euq      /login 404, /euq-login: Security Management Appliance page with NG_SMA
  patched  404 everywhere
  echo     every path returns the login page (control must suppress it)
  partial  /login answers 200 without the markers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CSMD_MODE", "patched")
LOGIN = ('<html><head><title>Cisco IronPort M170 (Security Management) Login</title></head>'
         '<body><span id="ver">Version: 12.0.0-452</span><div class="ext_login_model">Cisco M170</div>'
         '<script>var app="SecurityManagementApp";</script></body></html>')
EUQ = ('<html><head><title>Cisco Security Management Appliance</title></head>'
       '<body><div id="NG_SMA">End-User Quarantine</div></body></html>')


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
            return self._send(200, LOGIN)
        if path == "/login":
            if MODE == "vuln":
                return self._send(200, LOGIN)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        if path == "/euq-login" and MODE == "euq":
            return self._send(200, EUQ)
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
