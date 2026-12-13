#!/usr/bin/env python3
"""Horos Web Portal mock — "..././/" style traversal in the request path.

HOROS_MODE:
  vuln     a path of ".../...//" climbs to /etc/passwd and returns it, other files 404
  patched  traversal paths answer 404
  always   every non-root path returns passwd content (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HOROS_MODE", "patched")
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
        p = self.path
        if p == "/":
            return self._send(200, "<html><head><title>Horos Web Portal</title></head></html>")
        if MODE == "always":
            return self._send(200, PASSWD)
        if MODE == "vuln" and p.startswith("/.../...//") and p.endswith("/etc/passwd"):
            return self._send(200, PASSWD)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
