#!/usr/bin/env python3
"""Moxa MXview detected mock (no CVE).

MXDET_MODE
  vuln     /index_en.htm carries the title, MXviewClientSetup and Moxa Inc.
  vuln2    / carries the title and img/MoxaLogo (no /index_en.htm)
  patched  nothing MXview (404 / generic page)
  echo     every path returns the /index_en.htm page (control must suppress it)
  partial  title only, no product markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MXDET_MODE", "patched")
INDEX = "<html><head><title>MXview</title></head><body><a href=\"MXviewClientSetup.exe\">Client</a> Copyright Moxa Inc.</body></html>"
ROOT = "<html><head><title>MXview</title></head><body><img src=\"img/MoxaLogo.png\"></body></html>"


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
            return self._send(200, INDEX)
        if MODE == "vuln" and path == "/index_en.htm":
            return self._send(200, INDEX)
        if MODE == "vuln2" and path == "/":
            return self._send(200, ROOT)
        if MODE == "partial" and path in ("/", "/index_en.htm"):
            return self._send(200, "<html><head><title>MXview</title></head></html>")
        if MODE == "patched" and path == "/":
            return self._send(200, "<html><body>Welcome</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
