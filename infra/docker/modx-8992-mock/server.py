#!/usr/bin/env python3
"""MODX Revolution FileAPI.flash.image.swf mock (CVE-2014-8992).

MODX_MODE:
  vuln     the file is served byte for byte as shipped by MODX Revolution 2.3.2 (2070 bytes)
  patched  the file is served with other content (fixed release)
  echo     honeypot: every path answers 200 with a generic body of 2070 bytes
MODX_BASE: install folder, default "" (web root).
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MODX_MODE", "patched")
BASE = os.environ.get("MODX_BASE", "").rstrip("/")
PATH = BASE + "/manager/assets/fileapi/FileAPI.flash.image.swf"
VULN = base64.b64decode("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")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "echo":
            self._send(200, b"x" * len(VULN))
        elif path == PATH and MODE == "vuln":
            self._send(200, VULN, "application/x-shockwave-flash")
        elif path == PATH:
            self._send(200, b"CWS" + b"\0" * (len(VULN) - 3), "application/x-shockwave-flash")
        else:
            self._send(404, b"<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
