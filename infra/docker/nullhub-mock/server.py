#!/usr/bin/env python3
"""NullHub GET /api/status. vuln: no token set (2026.5.29); patched: bearer token required."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NULLHUB_MODE", "patched")
STATUS = ('{"hub":{"version":"2026.5.29","platform":"x86_64-linux","pid":7,"uptime_seconds":42,'
          '"access":{"browser_open_url":"http://nullhub.localhost:19800"}},"components":{}}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, '{"status":"ok","version":"1.0","uptime_seconds":3}')
        if self.path != "/api/status":
            return self._send(404, '{"error":"not found"}')
        if MODE == "vuln":
            return self._send(200, STATUS)
        if MODE == "old":  # 2026.3.x has no "pid" field
            return self._send(200, STATUS.replace('"pid":7,', "").replace("2026.5.29", "2026.3.21"))
        self._send(401, '{"error":"unauthorized"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
