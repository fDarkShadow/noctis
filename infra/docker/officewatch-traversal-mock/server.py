#!/usr/bin/env python3
"""OfficeWatch directory traversal mock (no CVE).

OWT_MODE
  vuln      / has the OfficeWatch title; /..\\ x18 + windows/win.ini or boot.ini returns the file; absent files give 404
  patched   the traversal is rejected (404)
  catchall  every path returns the title and win.ini sections (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OWT_MODE", "patched")
PAGE = "<html><title>OfficeWatch</title></html>"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
BOOTINI = "[boot loader]\r\ntimeout=30\r\n"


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
        if MODE == "catchall":
            return self._send(200, PAGE + WININI)
        if self.path == "/":
            return self._send(200, PAGE)
        pre = "/" + "..\\" * 18
        if MODE == "vuln" and self.path.startswith(pre):
            f = self.path[len(pre):]
            if f == "windows/win.ini":
                return self._send(200, WININI)
            if f == "boot.ini":
                return self._send(200, BOOTINI)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
