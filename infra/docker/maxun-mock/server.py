#!/usr/bin/env python3
"""Maxun browser service /health (CVE-2026-156298).

MAXUN_MODE: vuln (endpoint returned) | patched (BROWSER_SERVICE_TOKEN set)"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MAXUN_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MAXUN_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            endpoint = '"wsEndpoint":"ws://localhost:3001/0123456789abcdef",' if VULN else ""
            self._send(200, '{"status":"healthy",' + endpoint + '"wsPort":3001,"healthPort":3002,'
                       '"timestamp":"2026-12-23T00:00:00.000Z"}', "application/json")
        elif self.path == "/":
            self._send(200, "Maxun Browser Service\nHealth: http://localhost:3002/health")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
