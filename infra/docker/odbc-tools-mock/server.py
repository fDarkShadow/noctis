#!/usr/bin/env python3
"""ODBC sample CGI mock. ODBC_MODE: vuln (getdrvrs.exe and dsnform.exe answer 200) | patched (404) |
echo (every path under /scripts/tools answers 200 -> the absent-file control suppresses it).
ODBC_ONLY: serve only this program (default both)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("ODBC_MODE", "patched")
ONLY = os.environ.get("ODBC_ONLY", "")
PROGS = ["getdrvrs.exe", "dsnform.exe"]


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
        p = urlsplit(self.path).path
        if MODE == "echo" and p.startswith("/scripts/tools/"):
            return self._send(200, "<html>ODBC tools</html>")
        for prog in PROGS:
            if p == "/scripts/tools/" + prog and MODE == "vuln" and ONLY in ("", prog):
                return self._send(200, "<html>ODBC drivers</html>")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
