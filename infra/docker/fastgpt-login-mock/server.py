#!/usr/bin/env python3
"""FastGPT password login mock (CVE-2026-40351).

FASTGPT_LOGIN_MODE: vuln (operator reaches the database), patched (body schema rejects it), echo (another
application that reflects the request body)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FASTGPT_LOGIN_MODE", "patched")
PRELOGIN = "/api/support/user/account/preLogin?username="
LOGIN = "/api/support/user/account/loginByPassword"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode() if isinstance(body, str) else json.dumps(body, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith(PRELOGIN):
            self._send(200, {"code": 200, "statusText": "", "message": "", "data": {"code": "Ab3dE9"}})
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.path != LOGIN:
            self._send(404, "Not found")
            return
        if MODE == "echo":
            self._send(500, raw)
            return
        try:
            body = json.loads(raw)
            password = body["password"]
        except (ValueError, KeyError, TypeError):
            self._send(500, {"code": 500, "statusText": "error", "message": "invalid", "data": None})
            return
        if MODE == "vuln" and isinstance(password, dict) and "$noctis" in password and body.get("code") == "Ab3dE9":
            self._send(500, {"code": 500, "statusText": "error", "message": "Can't use $noctis with String.",
                             "data": None})
        elif MODE == "patched" and not isinstance(password, str):
            self._send(500, {"code": 400, "statusText": "error", "message": "Data validation error", "data": None,
                             "zodError": [{"expected": "string", "code": "invalid_type", "path": ["password"],
                                           "message": "Invalid input: expected string, received object"}]})
        else:
            self._send(500, {"code": 503002, "statusText": "account_psw_error",
                             "message": "common:code_error.account_error", "data": None})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
