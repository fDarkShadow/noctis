#!/usr/bin/env python3
"""Basler IP camera web login mock (default account admin / admin).

POST /cgi-bin/auth_if.cgi?Login with Auth.Username / Auth.Password answers a plain-text status.

BASLER_MODE
  vuln       admin / admin -> "success: true / errorcode: 0"; any other account -> "success: false".
  patched    the password was changed: every login -> "success: false".
  acceptall  a broken service that answers "success: true" for ANY account (the feed's random-account
             control must suppress the finding).
  echo       not this bug: every path answers 200 and reflects the request body.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("BASLER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if MODE == "echo":
            self._send(200, "Basler echo: " + raw)
            return
        if self.path != "/cgi-bin/auth_if.cgi?Login":
            self._send(404, "Not found")
            return
        f = parse_qs(raw)
        user = f.get("Auth.Username", [""])[0]
        pw = f.get("Auth.Password", [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and user == "admin" and pw == "admin"):
            self._send(200, "success: true\nerrorcode: 0\n")
        else:
            self._send(200, "success: false\nerrorcode: 1\n")

    def do_GET(self):
        if MODE == "echo":
            self._send(200, "Basler echo: " + self.path)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
