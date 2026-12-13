#!/usr/bin/env python3
"""IlohaMail session parameter arbitrary file access mock.

ILOHA_MODE:
  vuln     /index.php?session=../../README%00 loads the file as a session (no timeout notice), other sessions time out
  patched  the session name is validated, every unknown session times out
  echo     honeypot: no page ever shows the timeout notice
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ILOHA_MODE", "patched")
HEAD = "<HTML>\n<HEAD><TITLE>IlohaMail</TITLE></HEAD>\n"
TIMEOUT = HEAD + "<BODY>Session timeout. Please log in again.</BODY></HTML>\n"
OK = HEAD + "<BODY>Welcome to IlohaMail</BODY></HTML>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        sess = parse_qs(u.query).get("session", [""])[0]
        if u.path != "/index.php":
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, OK)
        if MODE == "vuln" and sess.startswith("../") and sess.rstrip("\x00").endswith("README"):
            return self._send(200, OK)
        self._send(200, TIMEOUT)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
