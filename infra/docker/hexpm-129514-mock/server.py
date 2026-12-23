#!/usr/bin/env python3
"""hexpm vnd.hex+erlang body parser (CVE-2026-129514). HEXPM_MODE: vuln | patched | authall (401 to anything)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HEXPM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, message):
        data = ('{"message":"%s","status":%d}' % (message, code)).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Page not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/keys":
            return self._send(404, "Page not found")
        if MODE != "authall" and self.headers.get("Content-Type") == "application/vnd.hex+erlang":
            if not body.startswith(bytes([131])) or (MODE == "patched" and b"__struct__" in body):
                return self._send(400, "bad binary_to_term")
        self._send(401, "missing authentication information")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
