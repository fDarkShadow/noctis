#!/usr/bin/env python3
"""WordPress Store Locator Plus mock — downloadcsv.php executes the posted SQL query.

SLP_MODE:
  vuln     the multipart "query" field is "executed": SELECT CONCAT(0x4e4f43544953,A*B) returns NOCTIS<A*B>.
  patched  the endpoint requires authentication (403).
  echo     honeypot returning the posted query text itself (the product is never computed).
SLP_DIR  install folder, default "/blog".
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SLP_MODE", "patched")
DIR = os.environ.get("SLP_DIR", "/blog")
PATH = DIR + "/wp-content/plugins/store-locator-le/downloadcsv.php"
MUL = re.compile(r"SELECT\s+CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\)", re.I)
CTL = re.compile(r"SELECT\s+CONCAT\(0x4e4f43544953,0x78\)", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/csv"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        if urlsplit(self.path).path != PATH:
            return self._send(404, "Not Found", "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        if MODE == "patched":
            return self._send(403, "Forbidden", "text/plain")
        if MODE == "echo":
            return self._send(200, raw)
        m = MUL.search(raw)
        if m:
            return self._send(200, "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2))))
        if CTL.search(raw):
            return self._send(200, "NOCTISx\n")
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
