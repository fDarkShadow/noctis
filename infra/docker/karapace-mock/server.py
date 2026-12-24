#!/usr/bin/env python3
"""Karapace schema registry mock: OAuth configured, 5.0.1 (vuln) or 5.0.2 (patched)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("KARAPACE_MODE", "patched") == "vuln"
# "", "other" (another application), "open" (no OAuth configured: any token is accepted)
VARIANT = os.environ.get("KARAPACE_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/vnd.schemaregistry.v1+json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "other":
            return self._send(200, "[]")
        if self.path == "/_health":
            return self._send(200, '{"karapace_version":"%s","status":{"schema_registry_ready":true},"healthy":true}'
                              % ("5.0.1" if VULN else "5.0.2"))
        if self.path != "/subjects":
            return self._send(404, '{"error_code":404,"message":"Not Found"}')
        if VARIANT == "open":
            return self._send(200, "[]")
        auth = self.headers.get("Authorization")
        if auth and auth.startswith("Bearer "):
            return self._send(401, '{"error":"Unauthorized","reason":"Invalid token/payload"}')
        if VULN:
            return self._send(200, '["orders-value"]')
        self._send(401, '{"error":"Unauthorized","reason":"Missing or invalid Authorization header"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
