#!/usr/bin/env python3
"""Greenbone Security Assistant default-credentials login mock.

GSA_CREDS_MODE:
  vuln     /omp accepts admin:admin (303 + token), any other pair is refused
  patched  every pair is refused
  echo     honeypot: every login is accepted (the random-credential control must discard it)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GSA_CREDS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == "/login/":
            return self._send(200, "<html><head><title>Greenbone Security Assistant</title></head><body>Login</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode(errors="replace")
        if self.path != "/omp":
            return self._send(404, "Not found")
        fields = dict(re.findall(r'name="(\w+)"\r\n\r\n(.*?)\r\n--', raw, re.S))
        ok = MODE == "echo" or (MODE == "vuln" and fields.get("login") == "admin" and fields.get("password") == "admin")
        if ok:
            return self._send(303, "", {"Location": "/omp?r=1&token=0123abcd"})
        self._send(200, "<html><body>Login failed</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
