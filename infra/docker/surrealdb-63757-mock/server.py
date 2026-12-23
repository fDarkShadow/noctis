#!/usr/bin/env python3
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SURREALDB_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if VARIANT == "other":
            return self._send(200, '{"result":[]}')
        head = {"surreal-version": "surrealdb/3.0.5" if MODE == "vuln" else "surrealdb/3.1.0"}
        if self.path != "/rpc" or b'"sessions"' not in body:
            return self._send(404, "{}", headers=head)
        if VARIANT == "v2":
            return self._send(200, '{"error":{"code":-32601,"message":"Method not found"}}', headers=head)
        if MODE == "vuln":
            return self._send(200, '{"result":["00000000-0000-4000-8000-000000000001"]}', headers=head)
        self._send(200, '{"error":{"code":-32602,"kind":"NotAllowed","message":"Method not allowed"},"id":1}', headers=head)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
