#!/usr/bin/env python3
"""Mobotix camera web interface mock (default account admin:meinsm).

MOBOTIX_MODE: vuln (admin:meinsm opens the live page) | patched (the password was changed, 401) |
blanket (honeypot: the live page is served to everybody)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MOBOTIX_MODE", "patched")
PAGE = ("<html><head><TITLE>MOBOTIX Live </TITLE></head><body><script>"
        "params['size']='640x480';params['camera']='both';params['quality']='60';</script></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _ok(self):
        h = self.headers.get("Authorization") or ""
        if not h.startswith("Basic "):
            return False
        try:
            return base64.b64decode(h[6:]).decode("latin1") == "admin:meinsm"
        except Exception:
            return False

    def do_GET(self):
        if MODE == "blanket" or (MODE == "vuln" and self._ok()):
            self._send(200, PAGE)
        else:
            self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="MOBOTIX"')])

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
