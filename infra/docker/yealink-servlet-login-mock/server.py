#!/usr/bin/env python3
"""Yealink IP phone web login (POST /servlet?p=login&q=login) mock (no CVE).

YL_MODE
  vuln      admin/admin is redirected to /servlet?p=status&q=load; any other pair gets 401
  patched   the default password was changed: every pair gets 401
  anyuser   not this bug: every pair is redirected to the status page (the feed's wrong-password control must keep it clean)
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("YL_MODE", "patched")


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

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin1"))
        if u.path != "/servlet" or u.query != "p=login&q=login":
            return self._send(404, "Not found")
        user = (form.get("username") or [""])[0]
        pwd = (form.get("pwd") or [""])[0]
        if MODE == "anyuser" or (MODE == "vuln" and user == "admin" and pwd == "admin"):
            return self._send(302, "", {"Location": "/servlet?p=status&q=load"})
        self._send(401, "<html><body>Login failed</body></html>")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
