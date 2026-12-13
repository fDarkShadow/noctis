#!/usr/bin/env python3
"""dotProject mock — /dotproject/modules/projectdesigner/gantt.php?dPconfig[root_dir]=<traversal> local file inclusion.

DPGANTT_MODE:
  vuln     the traversal to /etc/passwd returns the passwd content, other files 404
  patched  gantt.php answers 404 to any root_dir containing ../
  always   gantt.php returns passwd content for any request (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("DPGANTT_MODE", "patched")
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
        q = unquote(u.query)
        if u.path == "/dotproject/index.php":
            return self._send(200, "<html><head><title>dotProject Login</title></head></html>")
        if u.path == "/dotproject/modules/projectdesigner/gantt.php":
            if MODE == "always":
                return self._send(200, PASSWD)
            if MODE == "vuln" and q.startswith("dPconfig[root_dir]=") and q.rstrip("\x00").endswith("/etc/passwd"):
                return self._send(200, PASSWD)
            return self._send(404, "No such file")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
