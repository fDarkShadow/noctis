#!/usr/bin/env python3
"""Seagate NAS web interface mock. SGNAS_MODE: vuln (admin/admin logs in), patched (admin/admin refused),
acceptall (every login accepted -> random-password control suppresses). Sessions are per cookie."""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("SGNAS_MODE", "patched")
SESSIONS = set()
LOGIN = b"<html><head><title>Seagate NAS - Login</title></head><body><form><input name=\"p_user\"><input name=\"p_pass\"></form></body></html>"
ADMIN = (b"<html><body><a href=\"/logout.php\">Logout</a><h1>System Status</h1>"
         b"<a>Admin Password</a></body></html>")
DENIED = b"<html><body>Login required</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "PHPSESSID":
                return v
        return ""

    def do_GET(self):
        p = urlsplit(self.path).path
        if p == "/index.php":
            return self._send(200, LOGIN, [("Set-Cookie", "PHPSESSID=%s; path=/" % secrets.token_hex(8))])
        if p == "/admin/system_status.php":
            if self._sid() in SESSIONS:
                return self._send(200, ADMIN)
            return self._send(200, DENIED)
        self._send(404, b"Not found")

    def do_POST(self):
        if urlsplit(self.path).path != "/":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        u = (f.get("p_user") or [""])[0]
        pw = (f.get("p_pass") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and u == "admin" and pw == "admin"):
            SESSIONS.add(self._sid())
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
