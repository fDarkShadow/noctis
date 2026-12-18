#!/usr/bin/env python3
"""Tridium Niagara web interface detection mock (no CVE).

GET /prelogin

NIAGARA_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
  hdr      Server header names the Niagara Web Server on every reply, page without markers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("NIAGARA_MODE", "patched")
PAGE = "<html><head><script src=\"login/loginN4.js\"></script></head><body><img src=\"login/keys.png\"></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        if MODE == "hdr":
            self.send_header("Server", "Niagara Web Server/4.10")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/prelogin":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE in ("partial", "hdr"):
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
