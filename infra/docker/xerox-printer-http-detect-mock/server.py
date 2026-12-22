#!/usr/bin/env python3
"""Xerox printer web interface detected mock (no CVE).

GET / and GET /header.php?tab=status

XEROXPRN_MODE
  vuln     / carries a Xerox title
  status   only /header.php?tab=status carries the Xerox marker
  patched  neither page is served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without a Xerox marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("XEROXPRN_MODE", "patched")
PAGE = "<html><head><title>Xerox WorkCentre 7845</title></head><body><span id=\"signatureText1\">Xerox WorkCentre 7845</span></body></html>"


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
        if path == "/" and MODE == "vuln":
            return self._send(200, PAGE)
        if path == "/header.php" and MODE == "status":
            return self._send(200, PAGE)
        if path == "/" and MODE == "partial":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
