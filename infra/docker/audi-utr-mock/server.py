#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("UTR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
        if MODE == "catchall":
            return self._send(200, jpeg, "image/jpeg")
        if path == "/sd/carfind_cam_1.jpg":
            if MODE == "vuln":
                return self._send(200, jpeg, "image/jpeg")
            if MODE == "html":
                return self._send(200, "<html>index</html>", "text/html")
            return self._send(401, "Unauthorized")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
