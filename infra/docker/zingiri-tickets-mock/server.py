#!/usr/bin/env python3
"""Zingiri Tickets mock — /wordpress/wp-content/plugins/zingiri-tickets/log.txt.

ZT_MODE:
  vuln     log.txt returns the user record dump
  patched  the file does not exist (404)
  always   every request returns the dump (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ZT_MODE", "patched")
DUMP = "Array\n(\n    [id] => 1\n    [group_id] => 1\n    [dept_id] => 2\n    [email] => admin@example.test\n    [passwd] => 5f4dcc3b5aa765d61d8327deb882cf99\n)\n"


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
        if MODE == "always":
            return self._send(200, DUMP)
        p = urlsplit(self.path).path
        if MODE == "vuln" and p == "/wordpress/wp-content/plugins/zingiri-tickets/log.txt":
            return self._send(200, DUMP)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
