#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

# Upload router of DB-GPT 0.8.1 / 0.8.2 (CVE-2026-73034), checked against both wheels.
# Modes: vuln, patched, echo (answers every upload as if it had been accepted: an unrelated app).
MODE = os.environ.get("DBGPT_MODE", "patched")
EMPTY = '{"success":false,"err_code":"E000X","err_msg":"Uploaded file is empty","data":null,"host_name":"vm"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, '{"detail":"Not Found"}', "application/json")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "echo":
            return self._send(200, '{"success":true,"data":"ok"}', "application/json")
        if self.path != "/api/v1/python/file/upload" or b'name="file"' not in body:
            return self._send(404, '{"detail":"Not Found"}', "application/json")
        user = self.headers.get("user-id") or "001"
        if MODE != "vuln" and not re.fullmatch(r"[A-Za-z0-9_\-]+", user):
            return self._send(400, '{"detail":"Invalid user_id: only alphanumeric characters, underscores and hyphens are allowed"}', "application/json")
        self._send(200, EMPTY, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
