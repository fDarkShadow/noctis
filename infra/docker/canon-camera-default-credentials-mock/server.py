#!/usr/bin/env python3
"""Canon network camera admin page default-credentials mock (no CVE).

CANONCAM_MODE:
  vuln     Basic root:camera gets the administration page, other credentials get 401
  patched  every request gets 401
  echo     honeypot: every request gets the administration page
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CANONCAM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/admin/network.html":
            return self._send(404, "Not Found")
        auth = self.headers.get("Authorization", "")
        good = auth == "Basic " + base64.b64encode(b"root:camera").decode()
        if MODE == "echo" or (MODE == "vuln" and good):
            return self._send(200, "<html><h2>Administrator Password</h2><label>User</label><label>Password</label></html>")
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="Canon camera"'})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
