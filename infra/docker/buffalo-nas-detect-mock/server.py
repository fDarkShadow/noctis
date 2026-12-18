#!/usr/bin/env python3
"""Buffalo NAS web interface exposed mock (no CVE).

GET /

BFN_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  series   the page is titled with the TeraStation series name
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BFN_MODE", "patched")
PAGE = "<html><head><title>WebAccess</title><link rel=\"stylesheet\" href=\"/css/xtheme-buffalo.css\"></head><body>Buffalo WebAccess</body></html>"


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
            if MODE == "series":
                return self._send(200, "<html><head><title>TeraStation TS5400</title></head></html>")
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
