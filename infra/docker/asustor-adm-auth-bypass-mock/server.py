#!/usr/bin/env python3
"""ASUSTOR ADM initial setup page mock (no CVE).

ASUSTOR_MODE:
  vuln     /initial/index.cgi?act=register serves the register script, other act values a plain page
  patched  the setup page redirects to the login page
  echo     honeypot: every request serves the register script
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ASUSTOR_MODE", "patched")
REG = ("<html><head><script>var SID = 'abcdef0123456789'; var STATUS = 'register';</script></head>"
       "<body>ADM setup</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, loc=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        act = parse_qs(u.query).get("act", [""])[0]
        if MODE == "echo":
            return self._send(200, REG)
        if u.path == "/initial/index.cgi":
            if MODE == "vuln" and act == "register":
                return self._send(200, REG)
            if MODE == "patched":
                return self._send(302, "", "/portal/")
            return self._send(200, "<html><body>ADM</body></html>")
        self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
