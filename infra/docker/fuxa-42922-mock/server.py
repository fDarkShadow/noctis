#!/usr/bin/env python3
# FUXA guest token / Node-RED mock (CVE-2026-42922), replies as captured on the official 1.3.2 and 1.3.3 images.
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FUXA_MODE", "patched")
TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJpZCI6Imd1ZXN0In0.bm9jdGlz"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/nodered/settings":
            return self._send(404, {"error": "not_found"})
        token = self.headers.get("x-access-token")
        # "open": security disabled, anyone reads the settings without a token
        if MODE == "open" or (MODE == "vuln" and token == TOKEN):
            return self._send(200, {"httpNodeRoot": "/dashboard", "version": "4.1.8"})
        if token == TOKEN:
            return self._send(403, {"error": "forbidden_error", "message": "Authenticated user required!"})
        self._send(401, {"error": "unauthorized_error", "message": "Authentication required!"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/api/heartbeat":
            return self._send(200, {"message": "guest", "token": TOKEN})
        self._send(404, {"error": "not_found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
