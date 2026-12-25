#!/usr/bin/env python3
"""Jupyter Enterprise Gateway mock for CVE-2026-44181. Modes: vuln (3.2.3), patched (3.3.0),
server (a plain Jupyter Server, no gateway)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JEG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        if self.path != "/api":
            self._send(404, "Not found")
        elif MODE == "server":
            self._send(200, '{"version": "2.14.0"}', "application/json")
        else:
            gateway = "3.2.3" if MODE == "vuln" else "3.3.0"
            self._send(200, '{"version": "1.24.0", "gateway_version": "%s"}' % gateway, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
