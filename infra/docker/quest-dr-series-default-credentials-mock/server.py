#!/usr/bin/env python3
"""Quest DR Series appliance JSON-RPC Logon default credentials mock.

QUEST_MODE:
  vuln     administrator with the factory password gets a session, other logins are refused
  patched  every login is refused
  echo     honeypot: every login succeeds
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("QUEST_MODE", "patched")
OK = b'{"jsonrpc":"2.0","result":{"SessionCookie":"abcd1234ef","userRole":"administrator","ServiceID":"drs1"},"id":1}'
DENIED = b'{"jsonrpc":"2.0","error":{"code":-32000,"message":"Error: Login username or password incorrect"},"id":1}'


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
        if urlsplit(self.path).path != "/ws/v1.0/jsonrpc":
            return self._send(404, b"Not found")
        try:
            p = json.loads(raw)["params"]
        except Exception:
            return self._send(200, DENIED)
        ok = MODE == "echo" or (MODE == "vuln" and p.get("UserName") == "administrator" and p.get("Password") == "St0r@ge!")
        self._send(200, OK if ok else DENIED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
