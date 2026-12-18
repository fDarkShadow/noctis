#!/usr/bin/env python3
"""McAfee ePO agent handler mock (no CVE).

POST /spipe/pkg?Source=Agent_3.0.0

EPO_MODE
  vuln     202 OK reply ending in CR LF SPACE
  patched  404
  echo     202 OK ending in CR LF SPACE on every path (control must suppress it)
  partial  202 OK without the CR LF SPACE terminator (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("EPO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, text, body):
        raw = body.encode()
        self.send_response(code, text)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        path = urlsplit(self.path).path
        ok = MODE == "echo" or (path == "/spipe/pkg" and MODE in ("vuln", "partial"))
        if not ok:
            return self._send(404, "Not Found", "Not found")
        self._send(202, "OK", "OK\r\n " if MODE != "partial" else "OK")

    def do_GET(self):
        self._send(404, "Not Found", "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
