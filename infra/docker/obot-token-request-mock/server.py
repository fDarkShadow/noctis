#!/usr/bin/env python3
"""Obot POST /api/token-request mock — CVE-2026-114662. OBOT_MODE vuln|patched; OBOT_OTHER=1: unrelated API."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("OBOT_MODE", "patched") == "vuln"
OTHER = os.environ.get("OBOT_OTHER", "0") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        if self.path != "/api/token-request":
            return self._send(404, "404 page not found\n")
        try:
            body = json.loads(raw)
        except ValueError:
            return self._send(400, "invalid token request body: invalid character\n")
        if OTHER:
            return self._send(400, "cannot unmarshal number into field id of type string\n")
        if VULN and "id" in body and not isinstance(body["id"], str):
            return self._send(400, "invalid token request body: json: cannot unmarshal number into Go struct field "
                                   "tokenRequestRequest.id of type string\n")
        if not body.get("providerName") or not body.get("providerNamespace"):
            return self._send(400, "provider name and namespace are required\n")
        self._send(400, "auth provider not found\n")

    def do_GET(self):
        self._send(401, "unauthorized\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
