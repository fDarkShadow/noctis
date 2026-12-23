#!/usr/bin/env python3
"""Bytebase actuator info and GitLab login. Modes (BYTEBASE_MODE): vuln (1.0.0, contacts the given
GitLab), patched (1.0.1, unknown server), other (not Bytebase, same login answer). Nothing is fetched."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from mocklib import serve

MODE = os.environ.get("BYTEBASE_MODE", "patched")

INFO = ('{"version":"development","readonly":false,"demo":false,"host":"http://localhost",'
        '"port":"5678","needAdminSetup":false,"startedTs":1700000000}')

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/actuator/info" and MODE != "other":
            return self._send(200, INFO, "application/json")
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/auth/login/GITLAB_SELF_HOST":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(400, '{"message":"vcs do not exist, name: , ID: "}', "application/json")
        self._send(500, '{"message":"Fail to fetch user info from gitlab"}', "application/json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
