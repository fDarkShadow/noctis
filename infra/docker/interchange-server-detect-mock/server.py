#!/usr/bin/env python3
"""Interchange application server detection mock (no CVE).

VTTEST / HTTP/1.0

ICSRV_MODE
  vuln     VTTEST answered with "<path> not a Interchange catalog or help file"
  patched  VTTEST answered with a generic 400 error
  reflect  every request line is echoed back in a 200 page, including the method and path (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ICSRV_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_VTTEST(self):
        if MODE == "vuln":
            return self._send(404, "%s not a Interchange catalog or help file" % self.path)
        if MODE == "reflect":
            return self._send(200, "you sent: %s %s" % (self.command, self.path))
        self._send(400, "Bad request")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
