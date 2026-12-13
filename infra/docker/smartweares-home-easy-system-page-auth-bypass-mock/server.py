#!/usr/bin/env python3
"""Smartweares HOME easy system page authentication bypass mock.

SMARTWEARES_MODE:
  vuln     /web-en/system.html returns the page, other paths 404
  patched  /web-en/system.html is denied (403)
  echo     honeypot: every path returns the page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SMARTWEARES_MODE", "patched")
BODY = '<html><body><h1>Network Settings</h1><a>Change Password</a></body></html>'.encode()
PATH = '/web-en/system.html'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "echo":
            return self._send(200, BODY, 'text/html')
        if path == PATH:
            if MODE == "vuln":
                return self._send(200, BODY, 'text/html')
            return self._send(403, b"Forbidden")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
