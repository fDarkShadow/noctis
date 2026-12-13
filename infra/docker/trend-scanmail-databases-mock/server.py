#!/usr/bin/env python3
"""Trend ScanMail databases exposed mock (no CVE).

TSM_MODE
  vuln      /smconf.nsf and /smquar.nsf return a page naming Trend ScanMail
  patched   the databases answer 401
  catchall  every path returns the ScanMail page (the absent-name control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TSM_MODE", "patched")
PAGE = "<html><title>Trend ScanMail Configuration</title></html>"
DBS = ("/smconf.nsf", "/smquar.nsf")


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
            return self._send(200, PAGE)
        if self.path in DBS:
            return self._send(200, PAGE) if MODE == "vuln" else self._send(401, "Unauthorized")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
