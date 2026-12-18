#!/usr/bin/env python3
"""Sony Network Camera (SNC) web interface detected mock (no CVE).

GET /command/inquiry.cgi?inqjs=sysinfo

SONYSNC_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
  auth     401 with a Sony Network Camera SNC Basic realm on the path (the 401 branch)
  authall  401 with the realm on every path (a camera behind authentication: still reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SONYSNC_MODE", "patched")
PAGE = "var ModelName=\"SNC-CH120\";\nvar SoftVersion=\"1.8.0\";\nvar TitleBar=\"SNC-CH120\";\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        realm = {"WWW-Authenticate": 'Basic realm="Sony Network Camera SNC-CH120"'}
        if MODE == "authall" or (MODE == "auth" and path == "/command/inquiry.cgi"):
            return self._send(401, "Unauthorized", realm)
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/command/inquiry.cgi" and "inqjs=sysinfo" in self.path:
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
