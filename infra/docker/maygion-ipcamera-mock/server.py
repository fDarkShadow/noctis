#!/usr/bin/env python3
"""MayGion IP camera mock — GET /login.xml?user=&usr=&password=&pwd= login.

MAYG_MODE:
  vuln     admin/admin accepted (<Result><Success>1</Success>...<UserGroup>Admin</UserGroup>), other logins refused
  patched  default password changed (every login the scanner sends is refused)
  always   every login request returns the success document (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MAYG_MODE", "patched")
OK = "<?xml version=\"1.0\"?><Result><Success>1</Success><UserGroup>Admin</UserGroup></Result>"
FAIL = "<?xml version=\"1.0\"?><Result><Success>0</Success></Result>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/login.xml":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        if MODE == "always":
            return self._send(200, OK)
        good = q.get("user") == ["admin"] and q.get("password") == ["admin"] and q.get("pwd") == ["admin"]
        self._send(200, OK if (MODE == "vuln" and good) else FAIL)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
