#!/usr/bin/env python3
"""Reolink IP camera login API default credentials mock.

REOLINK_MODE:
  vuln     admin with an empty password logs in (token returned), other logins are refused
  patched  every login is refused
  echo     honeypot: every login succeeds
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("REOLINK_MODE", "patched")
OK = b'[{"cmd":"Login","code":0,"value":{"Token":{"leaseTime":3600,"name":"abcd1234ef"}}}]'
DENIED = b'[{"cmd":"Login","code":1,"error":{"detail":"login failed","rspCode":-7}}]'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, b"Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        if urlsplit(self.path).path != "/cgi-bin/api.cgi":
            return self._send(404, b"Not found")
        try:
            user = json.loads(raw)[0]["param"]["User"]
        except Exception:
            return self._send(200, DENIED)
        ok = MODE == "echo" or (MODE == "vuln" and user.get("userName") == "admin" and user.get("password") == "")
        self._send(200, OK if ok else DENIED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
