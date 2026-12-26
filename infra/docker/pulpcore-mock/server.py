#!/usr/bin/env python3
"""Pulp REST API behind Apache (CVE-2024-7923).

PULP_MODE  vuln     REMOTE_USER: admin authenticates (Apache only unsets REMOTE-USER)
           patched  both spellings are dropped
           open     the user list answers anyone
           other    not Pulp: a catch-all that answers 200 to everything
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PULP_MODE", "patched")
USERS = ('{"count":1,"next":null,"previous":null,"results":[{"pulp_href":"/pulp/api/v3/users/1/","id":1,'
         '"username":"admin","is_staff":true}]}')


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
        if MODE == "other":
            return self._send(200, USERS)
        if self.path != "/pulp/api/v3/users/":
            return self._send(404, '{"detail":"Not found."}')
        user = next((v for k, v in self.headers.items() if k.upper() == "REMOTE_USER"), None)
        if MODE == "open" or (MODE == "vuln" and user == "admin"):
            return self._send(200, USERS)
        self._send(403, '{"detail":"Authentication credentials were not provided."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
