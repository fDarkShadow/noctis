#!/usr/bin/env python3
"""Mock of the ADK web server (CVE-2026-4810). Modes: vuln (1.28.0), old (1.20.0, no /version),
nover (1.22.0, no /version, answers false), patched (1.28.1), newer (2.17.1, builder gone), lax (a later release answering false), catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ADK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "false")
        if self.path == "/list-apps":
            return self._send(200, '["demo"]')
        v = {"vuln": "1.28.0", "patched": "1.28.1", "newer": "2.17.1", "lax": "1.30.0"}.get(MODE)
        if self.path == "/version" and v:
            return self._send(200, '{"version":"%s","language":"python","language_version":"3.13.1"}' % v)
        self._send(404, '{"detail":"Not Found"}')

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "catchall":
            return self._send(200, "false")
        if self.path != "/builder/save?tmp=true" or MODE == "newer" or b'filename="../noctis/probe.yaml"' not in body:
            return self._send(404, '{"detail":"Not Found"}')
        if MODE == "old":
            return self._send(500, "Internal Server Error", "text/plain")
        if MODE == "patched" and b"args:" in body:
            return self._send(400, '{"detail":"Blocked key \'args\' found in \'../noctis/probe.yaml\'."}')
        self._send(200, "false")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
