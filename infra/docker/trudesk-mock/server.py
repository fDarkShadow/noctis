#!/usr/bin/env python3
"""Trudesk. Modes: vuln, patched (NODE_ENV=production), other, catchall (answers OK everywhere)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("TRUDESK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, "OK")
        if MODE == "other":
            return self._send(404, "Not found")
        if path == "/version":
            return self._send(200, '{"version":"1.2.11"}', "application/json")
        if path == "/":
            return self._send(200, "<html><head><title>Help desk &middot; Login</title></head><body>Trudesk v1.2.11</body></html>", "text/html")
        if path == "/debug/cache/refresh" and MODE == "vuln":
            return self._send(200, "OK")
        return self._send(404, "<title>Trudesk</title>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
