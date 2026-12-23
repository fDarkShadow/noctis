#!/usr/bin/env python3
"""SICK Lector85x mock: CROWN REST DeviceIdent variable (CVE-2026-2330/2331)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

NAME = os.environ.get("SICK_NAME", "Lector85x")
VERSION = os.environ.get("SICK_VERSION", "2.8.0")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/DeviceIdent":
            self._send(200, json.dumps({
                "header": {"status": 0, "message": "Ok"},
                "data": {"DeviceIdent": {"Name": NAME, "Version": VERSION}},
            }))
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
