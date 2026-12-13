#!/usr/bin/env python3
"""MongoDB unprotected HTTP REST interface mock (no CVE).

MGR_MODE
  vuln      /local/startup_log/ returns a REST document listing ("total_rows" : 1 ,)
  patched   the interface answers 401
  catchall  every path returns a listing (the absent-collection control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MGR_MODE", "patched")
LISTING = '{\n "offset" : 0,\n "rows": [ { "hostname" : "db1" } ],\n "total_rows" : 1 ,\n "query" : {} ,\n "millis" : 0\n}\n'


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
        if MODE == "catchall":
            return self._send(200, LISTING)
        if self.path == "/local/startup_log/":
            return self._send(200, LISTING) if MODE == "vuln" else self._send(401, "Unauthorized")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
