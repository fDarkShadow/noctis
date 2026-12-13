#!/usr/bin/env python3
"""HiSilicon ASIC firmware built-in web server directory traversal mock (no CVE).

HS_MODE
  vuln      "GET ../../etc/passwd" (no leading slash) and "GET ../../proc/version" return the file; anything else is 404
  patched   every such request is 404
  catchall  every path returns a passwd-like body and a kernel version line (the feed's absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HS_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1:bin:/bin:/bin/false\n"
VERSION = "Linux version 3.0.8 (gcc version 4.4.1) #1 PREEMPT\n"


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
            return self._send(200, PASSWD + VERSION)
        if MODE == "vuln" and self.path == "../../etc/passwd":
            return self._send(200, PASSWD)
        if MODE == "vuln" and self.path == "../../proc/version":
            return self._send(200, VERSION)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
