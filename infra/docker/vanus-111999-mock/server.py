#!/usr/bin/env python3
"""Vanus gateway CloudEvents receiver (CVE-2026-111999). Modes: vuln, patched (token required), catchall (500 on any path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VANUS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        parts = self.path.strip("/").split("/")
        if MODE == "catchall":
            return self._send(500, "Internal Server Error")
        if len(parts) != 5 or parts[0] != "namespaces" or parts[4] != "events":
            return self._send(500, "invalid request path")
        if MODE == "vuln":
            return self._send(500, '{"description": "resource not found","code":9400, "message": "eventbus not found"}')
        self._send(401, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
