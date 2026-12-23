#!/usr/bin/env python3
"""WebP Server Go mock. MODE: vuln (Windows host), patched (0.15.0), linux (0.14.4 where a backslash is
an ordinary character), catchall (an image for every path)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "WebP Server Go"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            return self._send(200, "WebP Server Go up and running!")
        path = unquote(self.path)
        image = b"\xff\xd8\xff\xe0" + b"mock-jpeg" * 8
        if MODE == "catchall":
            return self._send(200, image, "image/jpeg")
        if MODE == "vuln" and re.fullmatch(r"/(\.\.\\)+Windows\\Web\\Wallpaper\\Windows\\img0\.jpg", path):
            return self._send(200, image, "image/jpeg")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
