#!/usr/bin/env python3
"""Better Auth mock (CVE-2025-61928). BETTER_AUTH_MODE: vuln (userId in the body replaces the session) / patched
(401 without a session) / other (another server, 404) / validator (another API validating the body before
authentication: the same error with or without userId)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BETTER_AUTH_MODE", "patched")
REFILL = {"code": "REFILLAMOUNT_IS_REQUIRED_WHEN_REFILLINTERVAL_IS_PROVIDED",
          "message": "refillAmount is required when refillInterval is provided"}
DENIED = {"code": "UNAUTHORIZED_OR_INVALID_SESSION", "message": "Unauthorized or invalid session"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other" or self.path != "/api/auth/api-key/create":
            return self.send(404, {"message": "Not found"})
        if MODE == "validator":
            return self.send(400, REFILL)
        try:
            body = json.loads(raw)
        except ValueError:
            body = {}
        if MODE == "vuln" and body.get("userId"):
            return self.send(400, REFILL)
        self.send(401, DENIED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
