#!/usr/bin/env python3
"""Brother printer web interface detection mock (no CVE).

BROTHER_DETECT_MODE
  vuln     /general/status.html serves a "Brother HL-L2350DW series" page
  root     only / serves the Brother page
  patched  other device, no Brother title
  echo     every path returns the Brother page (control must suppress it)
  partial  200 pages without a Brother title (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BROTHER_DETECT_MODE", "patched")
PAGE = "<html><head><title>Brother HL-L2350DW series</title></head><body>Status</body></html>"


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
        if MODE == "partial" and path in ("/", "/general/status.html"):
            return self._send(200, "<html><head><title>Printer</title></head></html>")
        if MODE == "vuln" and path == "/general/status.html":
            return self._send(200, PAGE)
        if MODE == "root" and path == "/":
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
