#!/usr/bin/env python3
"""Linksys EA2700 apply.cgi next_page file read mock.

EA2700_MODE:
  vuln     POST /apply.cgi with change_action=gozila_cgi&next_page=/etc/passwd returns /etc/passwd, other files nothing
  patched  the request is refused (403)
  echo     honeypot: every POST returns the same passwd text
Every GET carries a WWW-Authenticate header naming the EA2700.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("EA2700_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="Linksys EA2700"'})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        q = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if self.path != "/apply.cgi":
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, PASSWD)
        if MODE == "patched":
            return self._send(403, "Forbidden")
        if q.get("change_action") == ["gozila_cgi"] and q.get("next_page") == ["/etc/passwd"]:
            return self._send(200, PASSWD)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
