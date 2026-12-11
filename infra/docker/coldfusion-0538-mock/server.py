#!/usr/bin/env python3
# Mock for CVE-2000-0538 — ColdFusion 4.5.1 administrator login page.
#
# CF_MODE
#   vuln     : /CFIDE/administrator/index.cfm -> legacy form (PasswordProvided, no cf50).
#   patched  : same page carries the cf50 marker (ColdFusion 5.0).
#   catchall : every path returns the legacy form (clean: no control difference).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CF_MODE", "patched")

LEGACY = b'<html><body><form method="post"><input type="password" name="PasswordProvided"></form></body></html>'
NEW = b'<html><body><!-- cf50 --><form method="post"><input type="password" name="cfadminPassword"></form></body></html>'


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = "Microsoft-IIS/4.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "catchall":
            self._send(200, LEGACY)
        elif path == "/CFIDE/administrator/index.cfm":
            self._send(200, LEGACY if MODE == "vuln" else NEW)
        else:
            self._send(404, b"<html><body>Not Found</body></html>")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
