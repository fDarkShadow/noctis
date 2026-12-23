#!/usr/bin/env python3
"""GPUStack worker API (CVE-2026-58658): /debug and /serveLogs served without authentication.

GPUSTACK_MODE:    vuln | patched
GPUSTACK_VARIANT: "" | other (another application with the same paths)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("GPUSTACK_MODE", "patched") == "vuln"
OTHER = os.environ.get("GPUSTACK_VARIANT", "") == "other"
DENIED = '{"code":401,"reason":"Unauthorized","message":"Invalid authentication credentials"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, body = 404, '{"detail":"Not Found"}'
        if self.path == "/version":
            code = 200
            body = '{"version":"1.4.2"}' if OTHER else '{"version":"v2.2.1","git_commit":"9e9f841"}'
        elif self.path == "/debug/log_level":
            code, body = (200, '"INFO"') if VULN else (401, DENIED)
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
