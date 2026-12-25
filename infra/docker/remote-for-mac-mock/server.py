#!/usr/bin/env python3
"""Remote for Mac mock (CVE-2025-34089): GET /api/getVersion.

RFM_MODE: vuln (2025.7, unknown devices accepted), patched (2025.8), auth (2025.7 requiring authentication),
other (another service's version API).
"""
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RFM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/api/getVersion":
            return self._send(404, "Not found", "text/plain")
        if MODE == "other":
            return self._send(200, '{"version":"1.2.3"}', "application/json")
        doc = {"version": "2025.8" if MODE == "patched" else "2025.7", "host.name": "mac", "osx.version": "15.5",
               "requires.auth": MODE == "auth", "supports.auth.pin": True, "http.port": 49152}
        self._send(200, json.dumps(doc), "application/json")

    def do_HEAD(self):
        self._send(404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
