#!/usr/bin/env python3
"""GPUStack server API (CVE-2026-102895): a spoofed loopback address is treated as the administrator.

GPUSTACK_MODE:    vuln | patched
GPUSTACK_VARIANT: "" | v1 (older /v1 API) | other (another application with the same paths)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("GPUSTACK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("GPUSTACK_VARIANT", "")
ME = "/v1/users/me" if VARIANT == "v1" else "/v2/users/me"
ADMIN = '{"username":"admin","is_admin":true,"is_active":true,"full_name":"Default System Admin","source":"Local","id":1}'
DENIED = '{"code":401,"reason":"Unauthorized","message":"Invalid authentication credentials"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, body = 404, '{"detail":"Not Found"}'
        if self.path == "/version":
            code = 200
            body = '{"version":"1.4.2"}' if VARIANT == "other" else '{"version":"v2.1.1","git_commit":"11accdf"}'
        elif self.path == ME:
            spoofed = self.headers.get("X-GPUStack-Real-IP") == "127.0.0.1"
            code, body = (200, ADMIN) if VULN and spoofed else (401, DENIED)
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
