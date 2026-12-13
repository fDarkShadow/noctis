#!/usr/bin/env python3
"""NETGEAR GS108T default-password web console mock.

GS108T_MODE:
  vuln     password "password" returns a session cookie that opens /sysinfo.html
  patched  every login is refused (no cookie)
  echo     honeypot: every login gets a cookie and /sysinfo.html is served to everyone
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("GS108T_MODE", "patched")
PAGE = "<html><body><h1>System Information</h1>MAC address 00:11:22:33:44:55</body></html>"
COOKIE = "Broadcom-WebSuperSmart=0a1b2c3d"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/sysinfo.html":
            if MODE == "echo" or (MODE == "vuln" and COOKIE in self.headers.get("Cookie", "")):
                return self._send(200, PAGE)
            return self._send(200, "<html><body>Login</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if self.path == "/login.cgi":
            pw = form.get("password", [""])[0]
            if MODE == "echo" or (MODE == "vuln" and pw == "password"):
                return self._send(200, "<html><body>ok</body></html>", {"Set-Cookie": COOKIE + "; path=/"})
            return self._send(200, "<html><body>Login failed</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
