#!/usr/bin/env python3
"""Apexis IP camera get_tutk_account.cgi disclosure mock (no CVE).

APX_MODE
  vuln      /get_status.cgi shows the APM-H marker; /get_tutk_account.cgi returns the account fields
  patched   get_tutk_account.cgi answers 401
  catchall  every path returns the marker and account fields (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("APX_MODE", "patched")
STATUS = "var ret_prot_mode='APM-H803';\n"
ACCOUNT = "var ret_tutk_user='demo';\nvar ret_tutk_pwd='example';\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, STATUS + ACCOUNT)
        if self.path == "/get_status.cgi":
            return self._send(200, STATUS)
        if self.path == "/get_tutk_account.cgi":
            return self._send(200, ACCOUNT) if MODE == "vuln" else self._send(401, "Unauthorized")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
