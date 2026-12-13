#!/usr/bin/env python3
"""Milesight camera vb.htm checkpassword default-credentials mock (no CVE).

MSCRED_MODE:
  vuln     admin / ms1234 (MD5 in the query) gets "OK checkpassword", other logins "NG checkpassword"
  patched  every login gets "NG checkpassword"
  echo     honeypot: every login gets "OK checkpassword"
"""
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MSCRED_MODE", "patched")
GOOD = "0:admin:" + hashlib.md5(b"ms1234").hexdigest()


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
        if u.path != "/vb.htm":
            return self._send(404, "Not Found")
        q = u.query
        if q.startswith("checkpassword="):
            if MODE == "echo" or (MODE == "vuln" and q[len("checkpassword="):] == GOOD):
                return self._send(200, "OK checkpassword\n")
            return self._send(200, "NG checkpassword\n")
        self._send(401, "Unauthorized")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
