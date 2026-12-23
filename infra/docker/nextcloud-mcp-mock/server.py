#!/usr/bin/env python3
"""Nextcloud MCP Server health and webhook routes, 0.117.1 (no secret) and 0.117.2."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("NCMCP_MODE", "patched") == "vuln"
# default | secret (0.117.2 with WEBHOOK_SECRET) | other (same webhook reply, another application)
VARIANT = os.environ.get("NCMCP_VARIANT", "default")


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
        if self.path == "/health/live" and VARIANT != "other":
            return self._send(200, '{"status":"alive","mode":"basic"}')
        self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/webhooks/nextcloud":
            return self._send(404, "Not Found", "text/plain")
        if VARIANT == "secret":
            return self._send(401, '{"status":"unauthorized"}')
        if VULN_MODE:
            return self._send(200, '{"status":"ignored","reason":"unsupported event"}')
        self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
