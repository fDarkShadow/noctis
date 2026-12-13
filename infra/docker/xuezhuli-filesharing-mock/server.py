#!/usr/bin/env python3
"""XuezhuLi FileSharing mock — /FileSharing/viewing.php?file_name=<traversal>.

XFS_MODE:
  vuln     file_name=<../ levels>etc/passwd returns the passwd content, other values an error
  patched  file_name is checked against the shared folder (always an error)
  always   any request returns passwd content (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("XFS_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"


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
        u = urlsplit(self.path)
        if u.path != "/FileSharing/viewing.php":
            return self._send(404, "Not found")
        if MODE == "always":
            return self._send(200, PASSWD)
        f = parse_qs(u.query).get("file_name", [""])[0]
        if MODE == "vuln" and f.startswith("../") and f.endswith("etc/passwd"):
            return self._send(200, PASSWD)
        self._send(200, "File not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
