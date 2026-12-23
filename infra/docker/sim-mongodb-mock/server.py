#!/usr/bin/env python3
"""Sim (SimStudio) MongoDB query route, modelled on releases 0.5.73 and 0.5.74."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SIM_MODE", "patched")

FIELDS = ["host", "port", "database", "username", "password", "collection"]
INVALID = json.dumps({
    "error": "Invalid request data",
    "details": [{"code": "invalid_type", "path": [f], "message": "Required"} for f in FIELDS],
}, separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json;charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "answers_all":
            self._send(400, INVALID)
        elif MODE == "other" or self.path != "/api/tools/mongodb/query":
            self._send(404, '{"error":"Not found"}')
        elif MODE == "vuln":
            self._send(400, INVALID)
        else:
            self._send(401, '{"error":"Internal authentication required"}')

    def do_GET(self):
        self._send(404, '{"error":"Not found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
