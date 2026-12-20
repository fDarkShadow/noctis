#!/usr/bin/env python3
"""Toshiba printer web interface detection (HTTP) mock (no CVE).

GET /TopAccess/

TOSHIBADET_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
  reflect  200 page echoing the requested path (the marker comes from the request)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("TOSHIBADET_MODE", "patched")
PAGE = "<html><head><title>TopAccess</title></head><body>TOSHIBA TopAccess</body></html>"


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
        if MODE == "reflect":
            return self._send(200, "<html><body><pre>GET " + self.path + "</pre></body></html>")
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/TopAccess/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
