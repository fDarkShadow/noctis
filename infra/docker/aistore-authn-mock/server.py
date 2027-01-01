#!/usr/bin/env python3
"""NVIDIA AIStore AuthN mock (CVE-2025-33185)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: 3.30 (user list without token) - patched: 3.31 (401) - other: unrelated API answering every path
MODE = os.environ.get("AUTHN_MODE", "patched")
ADMIN = ('{"admin":{"id":"admin","roles":[{"name":"Admin","desc":"AuthN administrator",'
         '"clusters":null,"buckets":null,"admin":true}]}}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, '{"items":{"id":"1","name":"demo"}}')
        if self.path != "/v1/users":
            return self._send(404, '{"message":"not found"}')
        if MODE == "vuln":
            return self._send(200, ADMIN)
        self._send(401, '{"message":"token required","method":"GET","url_path":"/v1/users","status":401}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
