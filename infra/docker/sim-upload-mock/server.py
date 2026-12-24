#!/usr/bin/env python3
"""Sim /api/files/upload: vuln rejects a form without files, patched wants a session, catchall answers every path alike."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SIM_UPLOAD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _drain(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_POST(self):
        body = self._drain()
        if MODE != "catchall" and self.path != "/api/files/upload":
            self._send(404, "Not found", "text/plain")
        elif MODE == "patched":
            self._send(401, '{"error":"Unauthorized"}')
        elif b'name="file"' not in body:
            self._send(400, '{"error":"InvalidRequestError","message":"No files provided"}')
        else:
            self._send(500, '{"error":"Error","message":"the mock stores nothing"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
