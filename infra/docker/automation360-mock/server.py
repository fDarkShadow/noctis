#!/usr/bin/env python3
"""Automation 360 Control Room mock (CVE-2024-6922). A360_MODE: vuln (v32), patched (v33, route gone) or echo
(catch-all answering every POST with the vulnerable reply)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("A360_MODE", "patched")
REPLY = '{"message":"Unable to connect to cloud control room."}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, '{"message":"Not found"}')

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "echo" or (MODE == "vuln" and self.path == "/v1/proxy/test"):
            return self._send(400, REPLY)
        self._send(404, '{"message":"Not found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
