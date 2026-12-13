#!/usr/bin/env python3
"""Invision Power Top Site List index.php offset SQL injection mock.

TOPSITE_MODE:
  vuln     /topsite/index.php prints the database syntax error when offset is not numeric
  patched  offset is cast to an integer, the page renders normally
  echo     honeypot: every request prints the error
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TOPSITE_MODE", "patched")
ERR = "<b>MySQL error</b>: You have an error in your SQL syntax; check the manual for the right syntax to use near '%s' at line 1"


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
        off = parse_qs(u.query).get("offset", ["0"])[0]
        if MODE == "echo":
            return self._send(200, ERR % "[ Problem Here ]")
        if u.path != "/topsite/index.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and not off.isdigit():
            return self._send(200, ERR % off)
        self._send(200, "<html><body>Sites</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
