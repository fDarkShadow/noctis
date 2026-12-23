#!/usr/bin/env python3
"""HAProxy Data Plane API mock (CVE-2026-109575).

DPAPI_MODE      "vuln" serves the information endpoint without credentials, "patched" (default) answers 401
DPAPI_API       API prefix served, "/v3" (default) or "/v2" for a 2.x build
DPAPI_VARIANT   "other": another product answering JSON on the same path without credentials
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

VULN = os.environ.get("DPAPI_MODE", "patched") == "vuln"
API = os.environ.get("DPAPI_API", "/v3")
OTHER = os.environ.get("DPAPI_VARIANT", "") == "other"
VERSION = "v2.9.6 2f9a1c3" if API == "/v2" else "v3.2.0 d5e775cc"


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != API + "/info":
            return self._send(404, '{"code":404,"message":"path not found"}')
        if OTHER:
            return self._send(200, '{"version":"v1.4.0","api":{"name":"inventory"},"system":{}}')
        if not VULN and not self.headers.get("Authorization"):
            return self._send(401, '{"code":401,"message":"unauthenticated for invalid credentials"}',
                              [("Www-Authenticate", 'Basic realm="API"')])
        self._send(200, '{"api":{"build_date":"2025-05-23T12:00:00.000Z","version":"%s"},"system":{}}\n' % VERSION)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
