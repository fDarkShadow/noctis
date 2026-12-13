#!/usr/bin/env python3
"""securitydbData.xml credentials disclosure mock.

SECDB_MODE:
  vuln     /conf/securitydbData.xml lists accounts with passwords
  patched  the file is not served (404)
  echo     honeypot: every path answers the same listing
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SECDB_MODE", "patched")
PAGE = ('<?xml version="1.0"?><AUTHORIZATION-DATA><DATA ownername="admin" password="s3cret"/></AUTHORIZATION-DATA>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/conf/securitydbData.xml":
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
