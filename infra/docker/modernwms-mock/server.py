#!/usr/bin/env python3
"""ModernWMS user list CVE-2024-57698: vuln, patched (401), other (no auth_string)."""
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MODERNWMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path.split("?")[0] != "/user/list" or MODE == "other":
            row = {"id": 1, "user_num": "admin", "user_name": "admin"}
        elif MODE == "vuln":
            row = {"id": 1, "user_num": "admin", "user_name": "admin", "auth_string": "0" * 32, "tenant_id": 1}
        else:
            return self._send(401, "", "application/json")
        body = {"isSuccess": True, "code": 200, "errorMessage": "", "data": {"rows": [row], "totals": 1}}
        self._send(200, json.dumps(body, indent=2), "application/json; charset=utf-8")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
