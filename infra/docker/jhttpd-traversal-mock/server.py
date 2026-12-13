#!/usr/bin/env python3
"""jHTTPd directory traversal mock (no CVE).

JHT_MODE
  vuln      ../ x16 + windows/win.ini returns win.ini sections (Server: jHTTPd/0.1a); absent files give 404
  patched   the traversal is rejected (404)
  catchall  every path returns win.ini sections (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JHT_MODE", "patched")
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
BOOTINI = "[boot loader]\r\ntimeout=30\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "jHTTPd/0.1a"

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, WININI)
        pre = "/" + "../" * 16
        if MODE == "vuln" and self.path.startswith(pre):
            f = self.path[len(pre):]
            if f == "windows/win.ini":
                return self._send(200, WININI)
            if f == "boot.ini":
                return self._send(200, BOOTINI)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
