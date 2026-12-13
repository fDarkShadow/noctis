#!/usr/bin/env python3
"""Mereo web server directory traversal mock (no CVE).

MRO_MODE
  vuln      /%80../ x8 + windows/win.ini returns win.ini sections (no Server header, like Mereo); absent files give 404
  patched   the traversal is rejected (404)
  catchall  every path returns win.ini sections with no Server header (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MRO_MODE", "patched")
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
BOOTINI = "[boot loader]\r\ntimeout=30\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return ""

    def send_response(self, code, message=None):
        # Mereo sends no Server header: skip the base class's Server and Date headers.
        self.send_response_only(code, message)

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
        pre = "/%80.." * 8 + "/"
        if MODE == "vuln" and self.path.startswith(pre):
            f = self.path[len(pre):]
            if f == "windows/win.ini":
                return self._send(200, WININI)
            if f == "boot.ini":
                return self._send(200, BOOTINI)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
