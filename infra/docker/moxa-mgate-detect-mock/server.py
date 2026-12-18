#!/usr/bin/env python3
"""Moxa MGate gateway web console detection mock (no CVE).

GET /Overview.html

MOXA_MGATE_DETECT_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  alt      older layout: only the &nbsp;MGate&nbsp; label
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MOXA_MGATE_DETECT_MODE", "patched")
PAGE = "<html><head><title>Overview</title></head><body><h2>Welcome to MGate MB3180 web console</h2><table><tr><td>Model name</td></tr><tr><td>MGate MB3180</td></tr></table></body></html>"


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
        if path == "/Overview.html":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "alt":
                return self._send(200, "<html><body><td>&nbsp;MGate&nbsp;MB3180</td></body></html>")
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
