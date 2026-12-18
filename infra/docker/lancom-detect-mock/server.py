#!/usr/bin/env python3
"""LANCOM device web interface mock (no CVE).

LANCOMDET_MODE
  vuln        GET /: Server header "LANCOM 1781EF+ 10.12.0123 / 14.05.2018" + headerp home page
  title       like vuln, home page with only the "LANCOM Systems Homepage" title (second marker)
  patched     404 everywhere
  noheader    LANCOM home page but a generic Server header (the header is required)
  nomarker    LANCOM Server header but a home page without the markers (FP guard)
  echo        LANCOM header and home page on every path (control must suppress it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LANCOMDET_MODE", "patched")
PAGE = '<html><body><td class="x" id="headerp">LANCOM 1781EF+</td></body></html>'
PAGE_TITLE = "<html><head><title>LANCOM Systems Homepage</title></head><body>Welcome</body></html>"
PAGE_NONE = "<html><head><title>Welcome</title></head><body>Hello</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        if MODE in ("vuln", "title", "nomarker", "echo"):
            return "LANCOM 1781EF+ 10.12.0123 / 14.05.2018"
        return "nginx"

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
        if path == "/":
            if MODE in ("vuln", "noheader"):
                return self._send(200, PAGE)
            if MODE == "title":
                return self._send(200, PAGE_TITLE)
            if MODE == "nomarker":
                return self._send(200, PAGE_NONE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
