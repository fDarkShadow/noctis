#!/usr/bin/env python3
"""Apache Pulsar Manager. Modes: vuln, patched (operation requires login), other, catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PM_MODE", "patched")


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
        if MODE == "catchall":
            return self._send(200, "11111111-2222-3333-4444-555555555555")
        if self.path == "/pulsar-manager/csrf-token" and MODE != "other":
            return self._send(200, "11111111-2222-3333-4444-555555555555")
        return self._send(404, "Not found")

    def do_PUT(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            return self._send(200, "{}", "application/json")
        if self.path != "/pulsar-manager/users/superuser" or MODE == "other":
            return self._send(404, "Not found")
        token = self.headers.get("X-XSRF-TOKEN")
        if not token or "XSRF-TOKEN=" + token not in (self.headers.get("Cookie") or ""):
            return self._send(403, '{"status":403,"error":"Forbidden"}', "application/json")
        if MODE == "patched":
            return self._send(401, '{"message":"Please login."}', "application/json")
        # An empty request fails validation before anything is stored.
        if body.strip() == b"{}":
            return self._send(200, '{"error":"User name cannot be empty"}', "application/json")
        return self._send(400, '{"error":"unexpected body"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
