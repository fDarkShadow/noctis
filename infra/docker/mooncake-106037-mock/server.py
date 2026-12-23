#!/usr/bin/env python3
"""Mock of the Mooncake Store REST service (CVE-2026-106037). Replies copied from mooncake_store_service.

MOONCAKE_MODE: vuln (no authentication) or patched (every /api route needs a credential).
MOONCAKE_VARIANT=catchall: every GET answers {"exists": false}.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("MOONCAKE_MODE", "patched") == "vuln"
CATCHALL = os.environ.get("MOONCAKE_VARIANT", "") == "catchall"
JSON = "application/json; charset=utf-8"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct=JSON):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if CATCHALL:
            return self._send(200, json.dumps({"exists": False}))
        if self.path.startswith(("/api/exist/", "/api/get/")):
            if not VULN:
                return self._send(401, json.dumps({"error": "Unauthorized"}))
            if self.path.startswith("/api/exist/"):
                return self._send(200, json.dumps({"exists": False}))
            return self._send(404, json.dumps({"error": "Key not found"}))
        return self._send(404, "404: Not Found", "text/plain; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
