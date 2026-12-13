#!/usr/bin/env python3
"""DVR thttpd mock — GET /../../..//etc/passwd directory traversal.

DVRTRAV_MODE:
  vuln     a path of ../ segments ending in etc/passwd returns the passwd content, other files 404
  patched  every ../ path answers 404
  always   every path other than / returns passwd content (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DVRTRAV_MODE", "patched")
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
        path = self.path
        if path == "/":
            return self._send(200, "<html><head><title>DVR LOGIN</title></head></html>")
        if MODE == "always":
            return self._send(200, PASSWD)
        if MODE == "vuln" and path.startswith("/../") and path.endswith("/etc/passwd"):
            return self._send(200, PASSWD)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
