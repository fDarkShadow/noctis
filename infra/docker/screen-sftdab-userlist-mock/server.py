#!/usr/bin/env python3
"""Screen SFT DAB userManager account list (CVE-2023-7328)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

# vuln | patched (login required) | catchall (every .cgx name answers the same) | empty (no account)
MODE = os.environ.get("SFTDAB_LIST_MODE", "patched")

USERS = ('{"ssbtType":"userManager","ssbtIdx":0,"ssbtObj":{"admin":false,"users":['
         '{"user":"mockaccount","type":"GUEST","connected":true,"info":{"ip":"192.0.2.10","tmo":60}}]}}')
EMPTY = '{"ssbtType":"userManager","ssbtIdx":0,"ssbtObj":{"admin":false,"users":[]}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall" and path.endswith(".cgx"):
            return self._send(200, USERS)
        if path != "/system/api/userManager.cgx":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(401, "Unauthorized")
        return self._send(200, EMPTY if MODE == "empty" else USERS)

    def do_POST(self):
        self._send(500, "the test never writes")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
