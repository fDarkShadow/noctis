#!/usr/bin/env python3
"""ejabberd web admin mock (no CVE).

GET /admin/doc/README.txt

EJD_MODE
  vuln     200 release notes naming ejabberd
  auth     401 with WWW-Authenticate: Basic realm="ejabberd"
  patched  404 everywhere
  echo     every path returns the release notes (control must suppress it)
  partial  200 README without the ejabberd marker, 401 with another realm (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("EJD_MODE", "patched")
README = "ejabberd 23.10 Release Notes\n\nThis document describes the main changes."


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, README)
        if path == "/admin/doc/README.txt":
            if MODE == "vuln":
                return self._send(200, README)
            if MODE == "auth":
                return self._send(401, "Unauthorized", [("WWW-Authenticate", 'basic realm="ejabberd"')])
            if MODE == "partial":
                return self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="router"')])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
