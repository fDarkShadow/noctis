#!/usr/bin/env python3
"""Serva32 backslash directory traversal mock (no CVE).

SV_MODE
  vuln      /..%5C x8 + / + windows/win.ini or boot.ini returns the Windows file (Server: Serva32); other names get 404
  patched   Serva32 1.2.1: the traversal gets 404
  catchall  every path answers 200 with win.ini content
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SV_MODE", "patched")
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
BOOTINI = "[boot loader]\r\ntimeout=30\r\n"
PREFIX = "/..%5C" * 8 + "/"


class Handler(BaseHTTPRequestHandler):
    server_version = "Serva32"
    sys_version = ""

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
        p = self.path
        if MODE == "catchall":
            self._send(200, WININI)
        elif MODE == "vuln" and p == PREFIX + "windows/win.ini":
            self._send(200, WININI)
        elif MODE == "vuln" and p == PREFIX + "boot.ini":
            self._send(200, BOOTINI)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
