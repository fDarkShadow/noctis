#!/usr/bin/env python3
"""Nuxt vite-node module endpoint (CVE-2023-54417).

NUXT_MODE: vuln (3.4.1), norender (3.4.1 on a host whose os-release cannot be read back),
legacy (3.0.0: a missing file is `200 {}`), patched (3.4.2: 403), catchall (same file whatever is asked), other (no such endpoint).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("NUXT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        prefix = "/__nuxt_vite_node__/module/"
        if MODE == "other" or not self.path.startswith(prefix):
            return self._send(404, "Not found")
        name = self.path[len(prefix):]
        rendered = ('{"code":"PRETTY_NAME=\\"Linux\\"\\nID=linux\\n\\n//# sourceMappingSource=vite-node\\n"}')
        if MODE == "catchall":
            return self._send(200, rendered, "application/json")
        if MODE == "patched":
            return self._send(403, '{"statusCode": 403}', "application/json")
        if name == "/etc/os-release" and MODE == "vuln":
            return self._send(200, rendered, "application/json")
        if MODE == "legacy" and name not in ("/etc/passwd", "/etc/os-release"):
            return self._send(200, "{}", "application/json")
        code = "VITE_ERROR" if name in ("/etc/passwd", "/etc/os-release") else "ERR_LOAD_URL"
        self._send(500, f'{{"statusCode": 500, "data": {{"code": "{code}", "id": "{name}"}}}}',
                   "application/json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
