#!/usr/bin/env python3
"""NetSaro Enterprise Messenger administration console login mock (no CVE).

GET  /            console page (<title>NetSaro Administration Console</title>)
POST /login.nsp   username echoed into a script block

NSLX_MODE
  vuln     the username is written into the reply unencoded
  patched  the username is HTML-encoded
  echo     honeypot: every path returns the console page and the unencoded username
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("NSLX_MODE", "patched")
PAGE = "<html><head><title>NetSaro Administration Console</title></head><body>Login</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo" or self.path == "/":
            return self._send(200, PAGE)
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        user = (form.get("username") or [""])[0]
        if MODE == "echo" or (self.path == "/login.nsp" and MODE == "vuln"):
            return self._send(200, "<html><body><script>var u=\"" + user + "\";</script></body></html>")
        if self.path == "/login.nsp":
            return self._send(200, "<html><body><script>var u=\"" + html.escape(user) + "\";</script></body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
