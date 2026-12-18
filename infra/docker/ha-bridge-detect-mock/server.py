#!/usr/bin/env python3
"""AVM HA Bridge web interface mock (no CVE).

GET /

HAB_MODE
  vuln     the start page carries the HA Bridge title and credit
  patched  another page
  echo     every path returns the start page (control must suppress it)
  partial  title without the BWS Systems credit (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HAB_MODE", "patched")
PAGE = "<html><head><title>HA Bridge</title></head><body><footer>Developed by BWS Systems</footer></body></html>"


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
        if path == "/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>HA Bridge</title></head><body>Hello</body></html>")
            return self._send(200, "<html><body>Router</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
