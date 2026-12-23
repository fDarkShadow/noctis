#!/usr/bin/env python3
"""HiveServer2 HTTP mode with SAML authentication: answers of /cliservice to bearer tokens (CVE-2026-53561)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

# vuln: 4.2.0 | patched: 4.2.1 | echo: not Hive, gives the same text to every request
MODE = os.environ.get("HIVE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "echo":
            return self._send(401, "Authentication Error: Token is expired\n")
        if self.path != "/cliservice":
            return self._send(404, "Not found\n")
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or not self.headers.get("X-Hive-Client-Identifier"):
            return self._send(401, "Authentication Error: Authorization header received from the client is empty.\n")
        try:
            fields = base64.b64decode(auth[7:]).decode().split(";")
        except ValueError:
            fields = []
        if len(fields) != 5:
            return self._send(401, "Authentication Error: Invalid token\n")
        # The signature of the test token is wrong: 4.2.0 lets it through to the expiry check.
        if MODE == "vuln":
            return self._send(401, "Authentication Error: Token is expired\n")
        return self._send(401, "Authentication Error: Token could not be verified\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
