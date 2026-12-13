#!/usr/bin/env python3
"""Beward IP camera default credentials mock.

BEWARD_MODE:
  vuln     /information.htm needs HTTP Basic; admin:admin is accepted (BEWARD_OPEN=1: no password at all)
  patched  admin:admin is refused (the page needs another password)
  echo     honeypot: every path returns the camera page to anyone
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BEWARD_MODE", "patched")
OPEN = os.environ.get("BEWARD_OPEN") == "1"
PAGE = "<html><script>var onloadFun = 1; var x = 'General.Network.PPPoE.Enabled&group=Network';</script></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path != "/information.htm":
            return self._send(404, "Not found")
        if MODE == "vuln" and OPEN:
            return self._send(200, PAGE)
        auth = self.headers.get("Authorization", "")
        want = "Basic " + base64.b64encode(b"admin:admin" if MODE == "vuln" else b"admin:Str0ng-and-unique").decode()
        if auth == want:
            return self._send(200, PAGE)
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="camera"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
