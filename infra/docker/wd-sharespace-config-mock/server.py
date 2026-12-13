#!/usr/bin/env python3
"""WD ShareSpace /admin/config.xml disclosure mock (no CVE).

WSC_MODE
  vuln      /admin/config.xml returns a configuration document (placeholder values)
  patched   the file answers 401
  catchall  every path returns the configuration document (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WSC_MODE", "patched")
CFG = '<?xml version="1.0"?>\n<config><certificate>PLACEHOLDER</certificate><sharename>Public</sharename></config>\n'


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
        if MODE == "catchall":
            return self._send(200, CFG)
        if self.path == "/admin/config.xml":
            return self._send(200, CFG) if MODE == "vuln" else self._send(401, "Unauthorized")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
