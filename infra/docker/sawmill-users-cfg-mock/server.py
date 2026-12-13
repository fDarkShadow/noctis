#!/usr/bin/env python3
"""Sawmill expression-evaluator users.cfg disclosure mock (route on the raw request line).

SAWMILL_CFG_MODE:
  vuln     the "ee" action evaluates read_file(); users.cfg is returned, other files give an error page
  patched  the "ee" action asks for a login
  echo     honeypot: every request returns the users.cfg text
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SAWMILL_CFG_MODE", "patched")
USERS = ('users = {\n  root_admin = {\n    username = "root_admin"\n    password_checksum = "0123456789abcdef"\n'
         '  }\n}\n')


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
        raw = self.requestline.split(" ")[1]
        if MODE == "echo":
            return self._send(200, "<pre>" + USERS + "</pre>")
        if not raw.startswith("/?a=ee&exp=error(read_file("):
            return self._send(404, "Not found")
        if MODE == "vuln":
            if "LogAnalysisInfo/users.cfg" in raw:
                return self._send(200, "<html><body>Error: <pre>" + USERS + "</pre></body></html>")
            return self._send(200, "<html><body>Error: could not read the file</body></html>")
        self._send(302, "Login required")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
