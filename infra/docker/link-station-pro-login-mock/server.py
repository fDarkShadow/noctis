#!/usr/bin/env python3
"""Link Station Pro admin login SQL injection mock (the SQL is emulated by regex, no database).

LINKSTATION_MODE:
  vuln     /link/index.php shows the login page; a quote-or-true condition in username and password logs in
  patched  the login only accepts the real credentials
  echo     honeypot: every login attempt answers with the admin area page
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LINKSTATION_MODE", "patched")
LOGIN = "<html><body><h1>Link Station Pro Admin Management Login</h1><form method='post'></form></body></html>"
OK = "<html><body>You have now logged in to the Link Station Pro Admin Area</body></html>"
FAIL = "<html><body>Link Station Pro Admin Management Login: invalid username or password</body></html>"
TAUTOLOGY = re.compile(r"'\s*or\s*'(\w+)'\s*=\s*'\1'\s*#", re.I)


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
        if urlsplit(self.path).path != "/link/index.php":
            return self._send(404, "Not found")
        self._send(200, LOGIN)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if urlsplit(self.path).path != "/link/index.php":
            return self._send(404, "Not found")
        user = form.get("username", [""])[0]
        pw = form.get("password", [""])[0]
        if form.get("op", [""])[0] != "adminlogin":
            return self._send(200, LOGIN)
        if MODE == "echo" or (MODE == "vuln" and TAUTOLOGY.search(user) and TAUTOLOGY.search(pw)):
            return self._send(200, OK)
        self._send(200, FAIL)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
