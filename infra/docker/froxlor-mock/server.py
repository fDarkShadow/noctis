#!/usr/bin/env python3
"""Froxlor mock — CVE-2015-5959 (logs/sql-error.log disclosure).

FROXLOR_MODE:
  vuln     /froxlor/logs/sql-error.log is served (PDO error lines).
  patched  logs/ is denied (403).
FROXLOR_DIR: install prefix (default /froxlor; "" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("FROXLOR_MODE", "patched") == "vuln"
DIR = os.environ.get("FROXLOR_DIR", "/froxlor").rstrip("/")

LOG = ("[2015-07-30 10:12:01] SQLSTATE[HY000] [1045] Access denied for user 'froxlor'@'localhost'\n"
       "[2015-07-30 10:12:05] SQLSTATE[HY000]: General error: 1 no such table: panel_settings\n")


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
        path = self.path.split("?", 1)[0]
        if VULN_MODE and path == DIR + "/logs/sql-error.log":
            self._send(200, LOG)
        elif not VULN_MODE and path.startswith(DIR + "/logs/"):
            self._send(403, "Forbidden")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
