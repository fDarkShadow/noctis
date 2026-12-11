#!/usr/bin/env python3
"""Moxa AWK mock — unauthenticated /systemlog.log (CVE-2016-8725).

Modes (MOXA_AWK_MODE):
  vuln      /systemlog.log returns device log lines, else 404.
  patched   the file asks for a login (401).
  catchall  honeypot: every path returns the same log text.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MOXA_AWK_MODE", "patched")

LOG = (
    "(1) 2016/10/05,13h:02m:44s [INFO] system boot\n"
    "(2) 2016/10/05,13h:02m:51s [INFO] WLAN1 up, client 00:11:22:33:44:55 associated\n"
)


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

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            self._send(200, LOG)
        elif MODE == "vuln" and path == "/systemlog.log":
            self._send(200, LOG)
        elif MODE == "patched" and path == "/systemlog.log":
            self._send(401, "Unauthorized")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
