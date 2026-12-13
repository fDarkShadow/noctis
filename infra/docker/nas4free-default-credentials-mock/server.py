#!/usr/bin/env python3
"""NAS4Free web GUI mock. NAS4_MODE: vuln (admin/nas4free logs in), patched (that password is refused),
acceptall (every login is accepted -> random-password control suppresses), nobrand (login page without NAS4Free)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("NAS4_MODE", "patched")
SID = "PHPSESSID=nas4freesession1234"
BRAND = b"Console" if MODE == "nobrand" else b"NAS4Free"
LOGIN = (b"<html><head><title>" + BRAND + b" - Login</title></head><body><form method=\"post\">"
         b"<input name=\"username\"><input type=\"password\" name=\"password\"></form></body></html>")
HOME = (b"<html><body><a href=\"system.php\">System</a> <a href=\"logout.php\">Logout</a></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if p == "/login.php":
            return self._send(200, LOGIN)
        if p == "/index.php":
            if SID in (self.headers.get("Cookie") or ""):
                return self._send(200, HOME)
            return self._send(302, b"", extra=[("Location", "login.php")])
        self._send(404, b"Not found")

    def do_POST(self):
        if urlsplit(self.path).path != "/login.php":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        pw = (f.get("password") or [""])[0]
        user = (f.get("username") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and user == "admin" and pw == "nas4free"):
            return self._send(302, b"", extra=[("Location", "index.php"), ("Set-Cookie", SID + "; path=/")])
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
