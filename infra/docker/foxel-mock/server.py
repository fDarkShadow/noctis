#!/usr/bin/env python3
"""Foxel file system API (CVE-2026-121555), replies copied from foxel:v2.4.0 and from its fix commit.
FOXEL_MODE: vuln, patched, mounted (vulnerable with a storage at /), other (not Foxel, same 404 shape)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FOXEL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/config/status":
            if MODE == "other":
                return self._send(404, '{"error":"HTTPException","detail":"Not Found"}')
            return self._send(200, '{"code":0,"msg":"ok","data":{"version":"v2.4.0","title":"Foxel","is_initialized":true,'
                                   '"default_language":"zh","app_domain":null,"file_domain":null}}')
        if not self.path.startswith(("/api/fs/stream/", "/api/fs/thumb/")) or MODE == "other":
            return self._send(404, '{"error":"HTTPException","detail":"Not Found"}')
        if MODE == "vuln":
            return self._send(404, '{"error":"HTTPException","detail":"No storage adapter for path"}')
        if MODE == "mounted":
            return self._send(404, '{"error":"HTTPException","detail":"File not found"}')
        self._send(401, '{"error":"HTTPException","detail":"Not authenticated"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
