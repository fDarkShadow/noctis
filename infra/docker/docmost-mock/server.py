#!/usr/bin/env python3
"""Docmost public avatar route (answers copied from 0.21.0 and the 0.22.0 check)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("DOCMOST_MODE", "patched") == "vuln"
CATCHALL = os.environ.get("DOCMOST_CATCHALL") == "1"
PACKAGE = '{\n  "name": "docmost",\n  "version": "0.21.0",\n  "private": true\n}\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        prefix = "/api/attachments/img/avatar/..%2F..%2F..%2F..%2F"
        if CATCHALL:
            self._send(200, PACKAGE)
        elif self.path.startswith(prefix):
            if not VULN:
                self._send(400, '{"message":"Invalid file id","statusCode":400}')
            elif self.path == prefix + "package.json":
                self._send(200, PACKAGE)
            else:
                self._send(404, '{"message":"File not found","statusCode":404}')
        else:
            self._send(404, '{"message":"Not Found","statusCode":404}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
