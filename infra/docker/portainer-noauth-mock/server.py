#!/usr/bin/env python3
"""Portainer /api/status mock (authentication disabled).

PORTAINER_MODE: vuln (Authentication false) | patched (Authentication true) |
blanket (honeypot: every path answers the no-auth status JSON)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PORTAINER_MODE", "patched")
NOAUTH = '{"Authentication":false,"EndpointManagement":true,"Snapshot":true,"Analytics":false,"Version":"1.19.2"}'
AUTH = '{"Authentication":true,"EndpointManagement":true,"Snapshot":true,"Analytics":false,"Version":"1.19.2"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "blanket":
            self._send(200, NOAUTH)
        elif path == "/api/status":
            self._send(200, NOAUTH if MODE == "vuln" else AUTH)
        else:
            self._send(404, '{"message":"Not found"}')

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
