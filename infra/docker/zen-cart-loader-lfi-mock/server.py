#!/usr/bin/env python3
"""Zen Cart mock — /zencart/index.php landing and /zencart/includes/initsystem.php?loader_file=<traversal>%00.

ZCL_MODE:
  vuln     loader_file=<traversal>/etc/passwd returns the passwd content, other values a warning
  patched  the loader_file parameter is ignored (blank page)
  always   any request returns passwd content (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("ZCL_MODE", "patched")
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
        if u.path == "/zencart/index.php":
            return self._send(200, "<html><head><meta name=\"generator\" content=\"shopping cart program by Zen Cart\"></head></html>")
        if u.path != "/zencart/includes/initsystem.php":
            return self._send(404, "Not found")
        q = unquote(u.query)
        if MODE == "always":
            return self._send(200, PASSWD)
        if MODE == "vuln" and q.startswith("loader_file="):
            v = q.split("loader_file=", 1)[1].rstrip("\x00")
            if v.startswith("../") and v.endswith("etc/passwd"):
                return self._send(200, PASSWD)
            return self._send(200, "Warning: include(%s): failed to open stream" % v)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
