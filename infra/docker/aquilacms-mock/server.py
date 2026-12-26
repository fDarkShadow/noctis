#!/usr/bin/env python3
"""AquilaCMS password reset endpoint (vuln | patched | catchall)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AQUILACMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/api/v2/user/resetpassword":
            return self._send(404, '{"message":"Api not found"}')
        try:
            data = json.loads(raw)
        except ValueError:
            return self._send(400, "{}")
        token = data.get("token")
        if MODE == "catchall":
            return self._send(200, '{"message":"Token valide"}')
        # No user has a pending token; only an operator object can match one.
        if MODE == "vuln" and isinstance(token, dict) and set(token) == {"$ne"}:
            return self._send(200, '{"message":"Token valide"}')
        self._send(200, '{"message":"Token invalide"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
