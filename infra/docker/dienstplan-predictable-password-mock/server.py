#!/usr/bin/env python3
"""Dienstplan about page mock (version banner).

DP_MODE
  vuln      /dienstplan/?page=login&action=about names "Dienstplan Version 2.2"
  patched   the same page names "Dienstplan Version 2.3"
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DP_MODE", "patched")
VER = "2.3" if MODE == "patched" else "2.2"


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
        page = "<html><body><h1>Dienstplan</h1><p>Dienstplan Version %s</p></body></html>" % VER
        if self.path == "/dienstplan/?page=login&action=about":
            return self._send(200, page)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
