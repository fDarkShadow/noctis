#!/usr/bin/env python3
"""Memphis management API mock: POST /api/usermgmt/login.

MEMPHIS_MODE: vuln (built-in root password), patched (ROOT_PASSWORD set), anyone (any password).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MEMPHIS_MODE", "patched")
PASSWORD = "memphis" if MODE == "vuln" else "Xq9-strong-pass-77"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, indent=4).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/api/usermgmt/login":
            return self._send(404, {"message": "Not found"})
        try:
            req = json.loads(raw)
        except ValueError:
            return self._send(400, {"message": "Bad request"})
        if MODE != "anyone" and (req.get("username") != "root" or req.get("password") != PASSWORD):
            return self._send(401, {"message": "Unauthorized"})
        self._send(200, {"internal_ws_pass": "mockpass", "jwt": "eyJhbGciOiJIUzI1NiJ9.e30.mock",
                         "username": "root", "user_type": "root"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
