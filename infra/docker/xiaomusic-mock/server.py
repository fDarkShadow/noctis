#!/usr/bin/env python3
"""xiaomusic mock (CVE-2026-10108). XIAOMUSIC_MODE: vuln (0.5.7), nodir (0.5.7 without music folder), patched (0.5.8)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("XIAOMUSIC_MODE", "patched")
VERSION = "0.5.8" if MODE == "patched" else "0.5.7"
NOT_FOUND = '{"detail":"File not found"}'


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<html><head><title>小爱音箱操控面板</title></head><body></body></html>",
                       "text/html; charset=utf-8")
        elif self.path == "/getversion":
            self._send(200, '{"version":"%s"}' % VERSION)
        elif self.path == "/music/" and MODE == "vuln":
            self._send(500, "Internal Server Error", "text/plain; charset=utf-8")
        else:
            self._send(404, NOT_FOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
