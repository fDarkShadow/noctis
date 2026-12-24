#!/usr/bin/env python3
"""Trilium Notes login / setup page mock (CVE-2025-68621)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

# vuln | patched | setup (vulnerable, not yet set up) | other (another application with versioned assets)
MODE = os.environ.get("MOCK_MODE", "patched")
VERSION = "0.101.0" if MODE == "patched" else "0.100.0"

LOGIN = ('<!DOCTYPE html><html><head><title>Login</title>'
         '<link rel="stylesheet" href="assets/v{v}/stylesheets/style.css">'
         '<script src="assets/v{v}/src/runtime.js" type="module"></script></head>'
         '<body><h1 class="text-center">Trilium Login</h1></body></html>')
SETUP = ('<!DOCTYPE html><html><head><title>Setup</title>'
         '<script src="assets/v{v}/src/runtime.js" type="module"></script></head>'
         '<body><noscript>Trilium requires JavaScript to be enabled.</noscript></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            if self.path == "/login":
                return self._send(200, LOGIN.format(v="0.1.0").replace("Trilium", "Acme"))
        elif MODE == "setup":
            if self.path == "/setup":
                return self._send(200, SETUP.format(v=VERSION))
            if self.path == "/login":
                return self._send(302, "", [("Location", "setup")])
        elif self.path == "/login":
            return self._send(200, LOGIN.format(v=VERSION))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
