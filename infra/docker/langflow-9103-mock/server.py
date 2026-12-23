#!/usr/bin/env python3
"""Langflow auto_login mock: vuln (1.10.0, long-lived token), patched (1.10.1, refresh token), nologin, other."""
import os
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/v1/version":
            version = "1.10.1" if MODE == "patched" else "1.10.0"
            package = "Other" if MODE == "other" else "Langflow"
            return self._send(200, json.dumps({"version": version, "package": package}, separators=(",", ":")),
                              "application/json")
        if self.path == "/api/v1/auto_login":
            if MODE == "nologin":
                return self._send(403, '{"detail":{"message":"Auto login is disabled"}}', "application/json")
            refresh = "eyJh.eyJi.c2ln" if MODE == "patched" else None
            return self._send(200, json.dumps({"access_token": "eyJh.eyJz.c2ln", "refresh_token": refresh,
                                               "token_type": "bearer"}, separators=(",", ":")), "application/json")
        self._send(404, '{"detail":"Not Found"}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
