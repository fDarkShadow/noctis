#!/usr/bin/env python3
"""AKIPS Network Monitor login command injection mock.

The vulnerable login hands the username to a shell; this mock only emulates the one command the check sends,
|| echo NOCTIS$((A*B)) (the product is computed here, no command runs).

AKIPS_INJECT_MODE:
  vuln     the injected echo prints NOCTIS<A*B> in the login reply
  patched  the username is treated as plain text (login failed page)
  echo     honeypot: the login reply reflects the raw username, never the product
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("AKIPS_INJECT_MODE", "patched")
EXPR = re.compile(r"^\|\|\s*echo NOCTIS\$\(\((\d+)\*(\d+)\)\)$")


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
        self._send(200, "<html><body>AKIPS login</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        data = parse_qs(self.rfile.read(n).decode(), keep_blank_values=True)
        user = data.get("username", [""])[0]
        if self.path != "/":
            return self._send(404, "Not found")
        if MODE == "vuln":
            m = EXPR.match(user)
            if m:
                return self._send(200, "<html><body>Login failed\nNOCTIS%d\n</body></html>" % (int(m.group(1)) * int(m.group(2))))
        if MODE == "echo":
            return self._send(200, "<html><body>Login failed for %s</body></html>" % user)
        self._send(200, "<html><body>Login failed for %s</body></html>" % html.escape(user))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
