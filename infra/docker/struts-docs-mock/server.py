#!/usr/bin/env python3
"""Struts 2 API documentation mock (no CVE).

STRUTSDOCS_MODE
  vuln     /struts/struts2-core-apidocs/index-all.html carries "Struts 2 Core"
  patched  404 everywhere
  echo     every path returns the page (control must suppress it)
  partial  the page is served without the marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("STRUTSDOCS_MODE", "patched")
PAGE = "<html><head><title>Index (Struts 2 Core 2.5.30 API)</title></head><body>All Classes</body></html>"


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
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/struts/struts2-core-apidocs/index-all.html":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
