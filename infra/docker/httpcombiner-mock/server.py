#!/usr/bin/env python3
"""HttpCombiner handler web.config disclosure mock (no CVE).

HCB_MODE
  vuln      /css/HttpCombiner.ashx?s=~/web.config&t=text/xml returns a web.config
  patched   the handler only serves css/js files (403 for web.config)
  catchall  every path returns a web.config (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HCB_MODE", "patched")
CFG = "<?xml version='1.0'?><!-- .NetConfiguration v4 --><configuration><configSections></configSections></configuration>"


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
        if self.path.startswith("/css/HttpCombiner.ashx"):
            if MODE == "vuln" and self.path == "/css/HttpCombiner.ashx?s=~/web.config&t=text/xml":
                return self._send(200, CFG)
            return self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
