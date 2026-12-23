#!/usr/bin/env python3
"""Tenda D151/D301 mock (CVE-2021-47802). TENDA_MODE: vuln, patched (login redirect) or catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TENDA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        image = b"\x00" * 64 + bytes.fromhex("800f07e78369b04076329c8e669379b87a") + b"\x11" * 512
        if MODE == "catchall" or (MODE == "vuln" and self.path == "/goform/getimage"):
            return self._send(200, image, "application/octet-stream")
        if self.path.startswith("/goform/"):
            return self._send(302, "", headers=[("Location", "/login.asp")])
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
