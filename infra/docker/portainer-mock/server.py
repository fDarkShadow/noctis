#!/usr/bin/env python3
# Mock for CVE-2018-19367 — Portainer without an administrator account.
#
# PORTAINER_MODE
#   vuln    : /api/users/admin/check answers 404 "User not found" (no admin yet).
#   patched : the same endpoint answers 204 (administrator exists).
#   blanket : every path answers 404 with the "User not found" message.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PORTAINER_MODE", "patched")
NOADMIN = '{"message":"User not found","details":"Object not found inside the database"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if code != 204:
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "blanket":
            self._send(404, NOADMIN)
        elif path == "/api/users/admin/check":
            if MODE == "vuln":
                self._send(404, NOADMIN)
            else:
                self._send(204)
        else:
            self._send(404, '{"message":"Not found"}')

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
