#!/usr/bin/env python3
"""Uebimiau session directory listing mock (no CVE).

USL_MODE
  vuln      /database/_sessions/ (under /, /mailpop, /webmail) returns a directory index
  patched   the directory answers 403
  catchall  every path returns the index (the absent-directory control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("USL_MODE", "patched")
INDEX = '<html><title>Index of /database/_sessions</title><a href="/database/">Parent Directory</a></html>'
PATHS = ("/database/_sessions/", "/mailpop/database/_sessions/", "/webmail/database/_sessions/")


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
        if MODE == "catchall":
            return self._send(200, INDEX)
        if self.path in PATHS:
            return self._send(200, INDEX) if MODE == "vuln" else self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
