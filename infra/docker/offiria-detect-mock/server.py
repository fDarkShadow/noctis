#!/usr/bin/env python3
"""Offiria detection mock (no CVE).

GET <OFFIRIA_DIR>/index.php

OFFIRIA_DETECT_MODE
  vuln     index.php carries the Offiria link text (installed under OFFIRIA_DIR, default /offiria)
  patched  nothing is served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("OFFIRIA_DETECT_MODE", "patched")
DIR = os.environ.get("OFFIRIA_DIR", "/offiria")
PAGE = "<html><head><title>Welcome</title></head><body><a href=\"/\">Offiria</a></body></html>"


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
        if path == DIR + "/index.php":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
