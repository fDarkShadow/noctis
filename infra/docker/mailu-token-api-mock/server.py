#!/usr/bin/env python3
"""Mailu admin REST API, PATCH /api/v1/token/<id> (CVE-2026-49217)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("MAILU_MODE", "patched") == "vuln"
OTHER = os.environ.get("MAILU_OTHER", "") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_PATCH(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        prefix = "/api/v1/token/"
        if OTHER or not self.path.startswith(prefix):
            return self._send(404, {"message": "Not Found"})
        if not VULN and not self.headers.get("Authorization"):
            return self._send(401, {"message": "A valid Authorization header is mandatory"})
        token = self.path[len(prefix):]
        self._send(404, {"code": 404, "message": "Record cannot be found for id %s or invalid id provided" % token})

    def do_GET(self):
        self._send(404, {"message": "Not Found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
