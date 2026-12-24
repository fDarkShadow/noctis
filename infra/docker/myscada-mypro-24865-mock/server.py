#!/usr/bin/env python3
"""mySCADA myPRO Manager mock (CVE-2025-24865): POST /get.

MYPRO_MODE:
  vuln     getSettings answers anonymously
  patched  every command needs a login (401)
  echo     every command returns the same settings-like JSON (must stay clean)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MYPRO_MODE", "patched")
SETTINGS = {"smtp": {"host": "mail.example.test", "port": 25, "auth": "login",
                     "user": "alerts@example.test", "pass": "NOCTIS-mock-secret"}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        if self.path != "/get":
            return self._send(404, {"error": "not found"})
        if MODE == "echo":
            return self._send(200, SETTINGS)
        if MODE != "vuln":
            return self._send(401, {"error": "unauthorized"})
        try:
            command = json.loads(raw).get("command")
        except (ValueError, AttributeError):
            command = None
        if command == "getSettings":
            return self._send(200, SETTINGS)
        self._send(400, {"error": "unknown command"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
