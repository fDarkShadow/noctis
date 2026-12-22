#!/usr/bin/env python3
"""code100x CMS mobile API mock (CVE-2026-8890)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("CODE100X_8890_MODE", "patched") == "vuln"
# "open400": another server answering 400 "User Not Found" to everyone (must not be reported)
OPEN400 = os.environ.get("CODE100X_8890_OPEN400", "") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/mobile/courses":
            return self._send(404, {"message": "Not found"})
        if OPEN400:
            return self._send(400, {"message": "User Not Found"})
        if VULN_MODE and self.headers.get("Auth-Key"):
            try:
                user = json.loads(self.headers.get("g") or "")
            except ValueError:
                return self._send(500, {"message": "Error fetching user courses", "error": {}})
            if not user:
                return self._send(400, {"message": "User Not Found"})
            return self._send(200, {"message": "User courses fetched successfully", "data": []})
        self._send(403, {"message": "Unauthorized"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
