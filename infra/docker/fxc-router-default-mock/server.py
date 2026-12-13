#!/usr/bin/env python3
"""FXC router default-credentials mock.

FXC_DEF_MODE:
  vuln     admin / admin opens /home.htm
  patched  every login gets the login-error page
  echo     honeypot: every login opens /home.htm
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("FXC_DEF_MODE", "patched")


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
        if self.path == "/":
            return self._send(200, "<html><form action=\"/cgi-bin/login.apply\" method=\"post\"></form></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if self.path != "/cgi-bin/login.apply":
            return self._send(404, "Not found")
        ok = form.get("username_input", [""])[0] == "admin" and form.get("password_input", [""])[0] == "admin"
        if MODE == "echo" or (MODE == "vuln" and ok):
            return self._send(200, "<script>window.open('/home.htm','_self');</script>")
        self._send(200, "<script>alert('login error');</script>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
