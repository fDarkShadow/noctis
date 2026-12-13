#!/usr/bin/env python3
"""Cisco Web Security Appliance web interface mock. CWSA_MODE: vuln (admin / ironport logs in), patched (that login is
refused), acceptall (every login is accepted -> the random-password control suppresses). The login reply sets the
authenticated cookie FIRST and a tracking cookie last, like the real appliance."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("CWSA_MODE", "patched")
AUTH = "authenticated=0a1b2c3d4e5f"
LOGIN = b"<html><head><title>Cisco IronPort Web Security Appliance - Login</title></head><body><form>Login</form></body></html>"
HOME = b"<html><body>System Status <span>Logged in as admin</span> <a href=\"/login?action=Logout\">Logout</a></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookies=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if p == "/login":
            return self._send(200, LOGIN, ["sessionid=s1; path=/"])
        if p == "/monitor/wsa_user_report":
            if AUTH in (self.headers.get("Cookie") or ""):
                return self._send(200, HOME)
            return self._send(302, b"", [])
        self._send(404, b"Not found")

    def do_POST(self):
        if urlsplit(self.path).path != "/login":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        u = (f.get("username") or [""])[0]
        pw = (f.get("password") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and u == "admin" and pw == "ironport"):
            return self._send(200, b"authenticated", [AUTH + "; path=/", "tracking=t1; path=/"])
        self._send(200, b"login failed", ["tracking=t1; path=/"])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
