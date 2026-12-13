#!/usr/bin/env python3
"""MultiCMS mock — /multicms/index.php landing and ?lng=<traversal>%00.

MCL_MODE:
  vuln     lng=<traversal>/etc/passwd returns the passwd content, other values a warning
  patched  the lng parameter is ignored (blank page)
  always   any request returns passwd content (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("MCL_MODE", "patched")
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
        if u.path != "/multicms/index.php":
            return self._send(404, "Not found")
        q = unquote(u.query)
        if not q:
            return self._send(200, "<html><a href=\"index.php?lng=en\">English</a></html>")
        if MODE == "always":
            return self._send(200, PASSWD)
        if MODE == "vuln" and q.startswith("lng="):
            v = q.split("lng=", 1)[1].rstrip("\x00")
            if v.startswith("../") and v.endswith("etc/passwd"):
                return self._send(200, PASSWD)
            return self._send(200, "Warning: include(%s): failed to open stream" % v)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
