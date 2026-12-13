#!/usr/bin/env python3
"""Vordel Gateway manager directory traversal mock (no CVE).

VOR_MODE
  vuln      /manager/..%2f x9 + etc%2fpasswd returns passwd content; absent files give 404
  patched   the traversal is rejected (404)
  catchall  every path returns passwd content (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VOR_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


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
            return self._send(200, PASSWD)
        pre = "/manager/" + "..%2f" * 9
        if MODE == "vuln" and self.path == pre + "etc%2fpasswd":
            return self._send(200, PASSWD)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
