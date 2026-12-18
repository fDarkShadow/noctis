#!/usr/bin/env python3
"""Loxone Miniserver detected mock (no CVE).

LOXDET_MODE
  vuln     Server: Loxone 12.1.11.9 on /, apiKey endpoint with version
  vuln2    no Server header, start page with the Loxone title and loxoneControl.js
  patched  nothing Loxone (404 / generic page)
  echo     every path returns the Loxone start page (control suppresses the body branch)
  partial  Loxone title but no page asset (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LOXDET_MODE", "patched")
PAGE = "<html><head><title>Loxone</title><script src=\"loxoneControl.js\"></script></head><body></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln":
            if path == "/":
                return self._send(200, "<html><body>Miniserver</body></html>", {"Server": "Loxone 12.1.11.9"})
            if path == "/jdev/cfg/apiKey" and self.headers.get("X-Requested-With") == "XMLHttpRequest":
                return self._send(200, "{'LL': {'control': 'dev/cfg/apiKey', 'value': '{'snr':'504F94A0','version':'12.1.11.9'}', 'Code': '200'}}")
        if MODE == "vuln2" and path == "/":
            return self._send(200, PAGE)
        if MODE == "partial" and path == "/":
            return self._send(200, "<html><head><title>Loxone</title></head></html>")
        if MODE == "patched" and path == "/":
            return self._send(200, "<html><body>Welcome</body></html>", {"Server": "nginx"})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
