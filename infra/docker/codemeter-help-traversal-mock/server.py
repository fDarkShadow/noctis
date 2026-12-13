#!/usr/bin/env python3
"""CodeMeter WebAdmin /$help/ directory traversal mock (no CVE).

CMT_MODE
  vuln      /$help/ + ../ x120 + WINDOWS/setuplog.txt returns the log; absent files give 404
  patched   the traversal is rejected (404)
  catchall  every path returns the log content (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CMT_MODE", "patched")
LOG = "Time,File,Line,Tag,Message\r\n2016-01-01,setup.c,10,INFO,done\r\n"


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
            return self._send(200, LOG)
        pre = "/$help/" + "../" * 120
        if MODE == "vuln" and self.path in (pre + "WINDOWS/setuplog.txt", "/" + pre.lstrip("/")):
            return self._send(200, LOG)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
