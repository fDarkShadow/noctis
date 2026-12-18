#!/usr/bin/env python3
"""Huawei iBMC web interface detection mock (no CVE).

GET /login.html, POST /bmc/php/getmultiproperty.php

HIBD_MODE
  vuln     login page with the title and lnkNetAddr; property query returns the system name
  patched  404 everywhere
  echo     every path returns the login page (control must suppress it)
  partial  200 login.html with the title but without lnkNetAddr (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HIBD_MODE", "patched")
LOGIN = '<html><head><title>iBMC Login</title></head><body><a id="lnkNetAddr">Network</a></body></html>'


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
        if path == "/login.html":
            if MODE == "vuln":
                return self._send(200, LOGIN)
            if MODE == "partial":
                return self._send(200, "<html><head><title>iBMC Login</title></head></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if MODE == "vuln" and urlsplit(self.path).path == "/bmc/php/getmultiproperty.php":
            return self._send(200, '{"data": {"SystemName": "RH2288H V3", "HostName": "ibmc01"}, "code": 0}')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
