#!/usr/bin/env python3
"""Langflow version and auto login mock. MODE: vuln (1.9.3, auto login), nologin (1.9.3, auto login off),
patched (1.9.4, auto login), other."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "uvicorn"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/v1/version":
            version = os.environ.get("MOCK_VERSION") or ("1.9.4" if MODE == "patched" else "1.9.3")
            package = "Other" if MODE == "other" else "Langflow"
            return self._send(200, json.dumps({"version": version, "main_version": version, "package": package},
                                              separators=(",", ":")), "application/json")
        if self.path == "/api/v1/auto_login":
            if MODE == "nologin":
                return self._send(403, '{"detail":{"message":"Auto login is disabled"}}', "application/json")
            return self._send(200, json.dumps({"access_token": "noctis-mock-token-0123456789", "token_type": "bearer"}),
                              "application/json")
        self._send(404, '{"detail":"Not Found"}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
