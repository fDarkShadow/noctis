#!/usr/bin/env python3
"""Trihedral VTScada Anywhere web interface detection mock (no CVE).

GET / (302 to /VTScada/anywhere/Page), GET /VTScada/anywhere/Page

VTSCADA_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     redirect on / and the page on every other path (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("VTSCADA_MODE", "patched")
PAGE = "<html><head><title>VTScada Anywhere login</title></head></html>"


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
        if path == "/" and MODE in ("vuln", "partial", "echo"):
            self.send_response(302)
            self.send_header("Server", "VTScada")
            self.send_header("Location", "/VTScada/anywhere/Page")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/VTScada/anywhere/Page":
            return self._send(200, PAGE)
        if MODE == "partial" and path == "/VTScada/anywhere/Page":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
