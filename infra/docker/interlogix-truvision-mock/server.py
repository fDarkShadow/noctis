#!/usr/bin/env python3
"""Interlogix TruVision login mock. IT_MODE: vuln (admin/1234 accepted), patched (never), open (any login accepted)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("IT_MODE", "patched")
PAGE = b'<html><script>var g_SoftWareVersion="V4.3.12";var g_HardWareVersion="D1";</script></html>'
LOGIN = b"<html><body>Login failed</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200 if urlsplit(self.path).path == "/Login.htm" else 404, LOGIN)

    def do_POST(self):
        if urlsplit(self.path).path != "/Login.htm":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode(errors="replace"))
        user = (f.get("username") or [""])[0]
        pw = (f.get("password") or [""])[0]
        if MODE == "open" or (MODE == "vuln" and (user, pw) == ("admin", "1234")):
            return self._send(200, PAGE)
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
