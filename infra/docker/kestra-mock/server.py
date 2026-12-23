#!/usr/bin/env python3
"""Kestra OSS API mock for CVE-2026-49869 (replies captured on 1.3.20 / 1.3.21).
Modes (KESTRA_MODE): vuln (1.3.20), patched (1.3.21), proxied (1.3.20 behind a proxy that enforces auth), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("KESTRA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = "1.3.21" if MODE == "patched" else "1.3.20"
        path = self.path.split("?")[0]
        if MODE == "other":
            self._send(404, '{"message":"Not Found"}', "application/json")
        elif path == "/api/v1/configs":
            self._send(200, '{"uuid":"x","version":"%s","edition":"OSS","commitId":"945f162"}' % version, "application/json")
        elif MODE == "vuln" and path.endswith("/configs"):
            self._send(404, '{"message":"Not Found","logref":null,"path":null}', "application/json")
        elif path.startswith("/api/"):
            self._send(401, "")
        else:
            self._send(200, "<title>Kestra</title>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
