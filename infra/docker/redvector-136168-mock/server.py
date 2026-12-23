#!/usr/bin/env python3
"""RedVector default API token (CVE-2026-136168). RV_MODE: vuln | patched | custom (token changed) | anytoken."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RV_MODE", "patched")
TOKEN = {"vuln": "redvector-dev-token", "custom": "s3cret-operator-token"}.get(MODE)
STATS = '{"evictions":0,"hit_rate":"0.0%","hits":0,"max_size":1000,"misses":0,"size":0}'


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
        if self.path == "/health":
            return self._send(200, '{"message":"RedVector AI Tools API Server is operational","status":"healthy"}')
        if self.path != "/api/cache/stats":
            return self._send(404, '{"error":"Not found"}')
        auth = self.headers.get("Authorization", "")
        if MODE == "anytoken" or (TOKEN and auth == "Bearer " + TOKEN):
            return self._send(200, STATS)
        self._send(401, '{"error":"Unauthorized"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
