#!/usr/bin/env python3
"""Lucee CFML server detection mock (no CVE).

LUCEE_MODE
  vuln     / serves the Lucee welcome page with an X-Lucee-Version header
  ctx      /lucee/admin/server.cfm serves the Server Administrator login page
  patched  not served (404)
  echo     every path returns the welcome page (control must suppress it)
  partial  200 page that only mentions Lucee in passing (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LUCEE_MODE", "patched")
WELCOME = "<html><body>You are now successfully running Lucee 5.4.6.9</body></html>"
ADMIN = ('<html><head><title>Lucee Server Administrator</title></head><body>'
         '<form class="LuceeForms" action="https://lucee.org/"></form></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, WELCOME, {"X-Lucee-Version": "5.4.6.9"})
        if MODE == "vuln" and path == "/":
            return self._send(200, WELCOME, {"X-Lucee-Version": "5.4.6.9"})
        if MODE == "ctx" and path == "/lucee/admin/server.cfm":
            return self._send(200, ADMIN)
        if MODE == "partial" and path == "/":
            return self._send(200, "<html><body>Lucee is a CFML engine, see the docs</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
