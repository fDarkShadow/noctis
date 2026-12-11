#!/usr/bin/env python3
"""Multiple DVR mock — GNU rsp web server, /download.rsp disclosure (CVE-2018-10676).

Modes (DVR_RSP_MODE):
  vuln      /download.rsp returns the account records; /login.rsp carries the Server header.
  patched   /download.rsp is 404.
  catchall  honeypot: every path returns the account records.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DVR_RSP_MODE", "patched")

ACCOUNTS = "user=admin\nuser=Cruise1\nlevel=2\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "GNU rsp/1.0")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            self._send(200, ACCOUNTS)
        elif path == "/login.rsp":
            self._send(200, "<html>login</html>", "text/html")
        elif MODE == "vuln" and path == "/download.rsp":
            self._send(200, ACCOUNTS)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
