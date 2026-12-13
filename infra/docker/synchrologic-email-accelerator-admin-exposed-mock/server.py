#!/usr/bin/env python3
"""Synchrologic Email Accelerator admin page mock.

SYNC_MODE
  vuln     /en/admin/aggregate.asp answers the admin page (with the rsg_admin_nav.css reference); other paths 404
  patched  every path 404 (admin area removed)
  blanket  every path answers the admin page (the absent-page control must catch it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SYNC_MODE", "patched")
PAGE = '<html><head><link rel="stylesheet" href="/css/rsg_admin_nav.css"><title>Email Accelerator - Aggregate</title></head><body>Accounts</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if MODE == "blanket" or (MODE == "vuln" and self.path == "/en/admin/aggregate.asp"):
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
