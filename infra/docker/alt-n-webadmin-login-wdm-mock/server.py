#!/usr/bin/env python3
"""Alt-N WebAdmin login.wdm template source disclosure mock (no CVE).

ALTNWDM_MODE
  vuln      /webadmin/login.wdm is the login page; /webadmin/login.wdm. returns template source
  patched   /webadmin/login.wdm. returns the normal page
  catchall  every path returns template source (the random-name control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ALTNWDM_MODE", "patched")
PAGE = "<html><title>WebAdmin Login</title></html>"
SRC = "<xsl:if test=\"x\">{/root/RequestedPage}</xsl:if>"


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
        if MODE == "catchall":
            return self._send(200, PAGE + SRC)
        if self.path == "/webadmin/login.wdm":
            return self._send(200, PAGE)
        if self.path == "/webadmin/login.wdm.":
            return self._send(200, PAGE + SRC if MODE == "vuln" else PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
