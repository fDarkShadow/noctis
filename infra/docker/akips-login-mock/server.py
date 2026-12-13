#!/usr/bin/env python3
"""AKIPS Network Monitor login form mock (no CVE).

AKIPS_MODE
  vuln     the username is run by a shell when it starts with "||" (emulated): `echo` with
           $((A-B)) or `expr A - B` in backticks is computed and printed in the page
  vuln_expr  same, but the shell has no $((...)) (only the expr form computes)
  patched  the username is only checked against the user list
  echo     reflects the whole POST body in the page, runs nothing
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("AKIPS_MODE", "patched")
ARITH = re.compile(r"\$\(\((\d+)-(\d+)\)\)")
EXPR = re.compile(r"`expr\s+(\d+)\s+-\s+(\d+)`")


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
        self._send(200, "<html><form method=\"post\"><input name=\"username\"><input name=\"password\"></form></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n).decode()
        if MODE == "echo":
            return self._send(200, "<html>Bad request: " + html.escape(raw) + "</html>")
        user = parse_qs(raw, keep_blank_values=True).get("username", [""])[0]
        out = ""
        if MODE in ("vuln", "vuln_expr") and user.startswith("|| echo "):
            arg = user[len("|| echo "):]
            if MODE == "vuln":
                arg = ARITH.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), arg)
            arg = EXPR.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), arg)
            out = arg
        self._send(200, "<html>Login failed\n" + html.escape(out) + "</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
